//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_attach_set.rs

use super::*;
use crate::attach::capture::{MULTI_LINK_MAX_SITES, multi_link_sites};

/// A library with more endpoints than this is large: it needs several passes
/// when many processes map it. One this small fits in one pass of single
/// links (512 endpoints).
const SMALL_LIBRARY_ENDPOINTS: usize = 512;

/// Of the links set while somebody waits, every fourth goes to those who wait.
const LINKS_BEFORE_A_TURN: usize = 3;

/// The libraries the user named, by every name they were seen under.
#[derive(Default)]
pub(super) struct Named {
    pub(super) paths: BTreeSet<String>,
    modules: BTreeSet<AttachModuleKey>,
    objects: BTreeSet<AttachObjectId>,
}

/// The endpoints of one library that wait for their hooks.
struct WaitingLibrary {
    rank: Rank,
    /// Endpoints of this library that are set already or failed.
    done: usize,
    endpoints: Vec<AttachEndpoint>,
    /// How many of them are set before another library has its turn.
    link: usize,
}

/// The one order of the libraries, the first field first.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Rank {
    not_named: bool,
    /// No process maps it now.
    unused: bool,
    large: bool,
    mappers: std::cmp::Reverse<usize>,
    size: usize,
    object: AttachObjectId,
}

/// One link's worth of endpoints.
type Link = Vec<AttachEndpoint>;

impl WaitingLibrary {
    fn into_links(self) -> Vec<Link> {
        self.endpoints
            .chunks(self.link.max(1))
            .map(<[AttachEndpoint]>::to_vec)
            .collect()
    }
}

/// The libraries that lead go one after the other; the rest has every fourth
/// link. The named ones lead, large or not; when none waits, the small ones in
/// use do. Of the rest each gets a link before one of them gets all of its
/// links, the one with the least done first: so all move on, also when a pass
/// has time for few of them.
fn in_turns(mut libraries: Vec<WaitingLibrary>) -> Vec<Link> {
    libraries.sort_by_key(|library| library.rank);
    let named = libraries.iter().any(|library| !library.rank.not_named);
    let (lead, mut rest): (Vec<_>, Vec<_>) = libraries.into_iter().partition(|library| {
        let rank = library.rank;
        if named {
            !rank.not_named
        } else {
            !rank.unused && !rank.large
        }
    });
    let mut turns: Vec<(usize, Rank, Link)> = Vec::with_capacity(rest.len());
    for library in &mut rest {
        let first = library.link.clamp(1, library.endpoints.len());
        let later = library.endpoints.split_off(first);
        let link = std::mem::replace(&mut library.endpoints, later);
        turns.push((library.done, library.rank, link));
    }
    turns.sort_by_key(|(done, rank, _)| (*done, *rank));
    let turns = turns.into_iter().map(|(_, _, link)| link);
    let mut waiting = turns.chain(rest.into_iter().flat_map(WaitingLibrary::into_links));
    let mut leading = lead.into_iter().flat_map(WaitingLibrary::into_links);
    let mut out = Vec::new();
    loop {
        let before = out.len();
        out.extend(leading.by_ref().take(LINKS_BEFORE_A_TURN));
        out.extend(waiting.next());
        if out.len() == before {
            return out;
        }
    }
}

impl InventoryAttachSet {
    /// Record one pass's mapper counts by raw object key (a catalog's
    /// objects with their mappings); keys that name no retained object
    /// are ignored, and an object seen under several keys sums them.
    /// `system_view` says whether the pass saw the whole system: only then
    /// do the counts estimate how many processes the kernel walks (review
    /// R4); a scope-limited view keeps none.
    pub(crate) fn note_mappers<'a>(
        &mut self,
        system_view: bool,
        counts: impl IntoIterator<Item = (&'a ObjectKey, usize)>,
    ) {
        self.mappers.clear();
        self.mappers_system_view = Some(system_view);
        if !system_view {
            return;
        }
        for (key, count) in counts {
            // A pair key's mappers run both files in an unknown split;
            // each side counts the whole key (an upper bound: budgets
            // stay conservative, never optimistic).
            if let Some(objects) = self.by_raw.get(key) {
                for &object in objects {
                    *self.mappers.entry(object).or_default() += count;
                }
            }
        }
    }

    /// What the last pass knew of the processes mapping `object`. A system
    /// pass that did not see it counts none.
    pub(crate) fn mappers(&self, object: AttachObjectId) -> MapperEstimate {
        match self.mappers_system_view {
            None => MapperEstimate::Unknown,
            Some(false) => MapperEstimate::ScopeLimited,
            Some(true) => MapperEstimate::System(self.mappers.get(&object).copied().unwrap_or(0)),
        }
    }
}

impl InventoryAttachSet {
    /// The same as [`Self::absorb`] for libraries the user named (`--manifest`,
    /// `--prearm-module`): their hooks come first, also those of a file that
    /// replaces one of them. With `--module` only the named libraries are read
    /// at all, so there is nothing to put first.
    pub(crate) fn absorb_named(
        &mut self,
        plan: &AttachPlan,
        pins: &PinnedObjects,
    ) -> AbsorbOutcome {
        let paths = plan.modules.iter().map(|module| module.path.clone());
        self.named.paths.extend(paths);
        self.absorb(plan, pins)
    }

    /// An admitted module is named when its path is, or when its file was
    /// named before under another path.
    pub(super) fn keep_named(&mut self, key: &AttachModuleKey, path: &str) {
        if !self.named.paths.contains(path) && !self.named.modules.contains(key) {
            return;
        }
        let Some(ModuleMembers::Known(members)) = self.module_members(key) else {
            return;
        };
        let objects: Vec<AttachObjectId> = members
            .iter()
            .filter_map(|id| self.endpoint(*id))
            .map(|endpoint| endpoint.object)
            .collect();
        self.named.objects.extend(objects);
        self.named.paths.insert(path.to_string());
        self.named.modules.insert(key.clone());
    }

    /// The one order in which waiting endpoints get their hooks; the capture
    /// keeps it link by link. First the libraries the user named, then the
    /// others. Among each: those that processes map before those nobody maps,
    /// small before large, most mapped first (with single links the number of
    /// processes does not matter), then by size. See [`in_turns`] for how the
    /// later ones move on beside the first. Endpoints of one library stay in
    /// ID order; those no admitted module claims count as a large library.
    ///
    /// The number of processes comes from the last pass over the whole system;
    /// without one, or with a limited view, it counts as zero for all.
    pub(crate) fn sort_drain_order(
        &self,
        endpoints: &mut [AttachEndpoint],
        backend: AttachBackend,
    ) {
        let mut known: BTreeMap<AttachObjectId, usize> = BTreeMap::new();
        for endpoint in &self.endpoints {
            *known.entry(endpoint.object).or_default() += 1;
        }
        // An object can hold endpoints of a small and of a large module.
        let mut waiting: BTreeMap<(AttachObjectId, usize), Vec<AttachEndpoint>> = BTreeMap::new();
        for endpoint in endpoints.iter() {
            let size = self.drain_size(endpoint);
            waiting
                .entry((endpoint.object, size))
                .or_default()
                .push(*endpoint);
        }
        let mut waiting_of: BTreeMap<AttachObjectId, usize> = BTreeMap::new();
        for ((object, _), endpoints) in &waiting {
            *waiting_of.entry(*object).or_default() += endpoints.len();
        }
        let mut libraries = Vec::with_capacity(waiting.len());
        for ((object, size), mut endpoints) in waiting {
            endpoints.sort_by_key(|endpoint| endpoint.id);
            let estimate = self.mappers(object);
            let mappers = match (backend, estimate) {
                (AttachBackend::Multi, MapperEstimate::System(count)) => count,
                _ => 0,
            };
            let link = match (backend, estimate) {
                (AttachBackend::Singles, _) => 1,
                // The capture finds the size of these links by measuring; a
                // turn must leave room for the largest.
                (AttachBackend::Multi, MapperEstimate::ScopeLimited) => MULTI_LINK_MAX_SITES,
                (AttachBackend::Multi, _) => multi_link_sites(estimate, None),
            };
            let all = known.get(&object).copied().unwrap_or(0);
            libraries.push(WaitingLibrary {
                rank: Rank {
                    not_named: !self.named.objects.contains(&object),
                    unused: estimate == MapperEstimate::System(0),
                    large: size > SMALL_LIBRARY_ENDPOINTS,
                    mappers: std::cmp::Reverse(mappers),
                    size,
                    object,
                },
                done: all.saturating_sub(waiting_of[&object]),
                endpoints,
                link,
            });
        }
        let ordered = in_turns(libraries).into_iter().flatten();
        for (place, endpoint) in endpoints.iter_mut().zip(ordered) {
            *place = endpoint;
        }
    }

    /// One endpoint's smallest admitting-module size: the per-endpoint
    /// hint, else the smallest recorded membership holding it, else
    /// `usize::MAX` when no admitted module claims it (those drain last).
    fn drain_size(&self, endpoint: &AttachEndpoint) -> usize {
        self.drain_hint
            .get(endpoint.id.0 as usize)
            .copied()
            .filter(|hint| *hint != usize::MAX)
            .or_else(|| {
                self.modules_with_member(endpoint.id)
                    .filter_map(|module| self.module_endpoints(module))
                    .min()
            })
            .unwrap_or(usize::MAX)
    }
}
