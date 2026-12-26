//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_attach_set.rs

use super::*;
use crate::attach::capture::multi_link_sites;

/// A library with more endpoints than this is large: it needs several passes
/// when many processes map it. One this small fits in one pass of single
/// links (512 endpoints).
const SMALL_LIBRARY_ENDPOINTS: usize = 512;

/// Of the links set while somebody waits, every fourth goes to the one who
/// waits: a large or unused library beside the small ones in use, and any
/// library beside the named ones.
const LINKS_BEFORE_A_TURN: usize = 3;

/// The endpoints of one library that wait for their hooks.
struct WaitingLibrary {
    /// A large library, or one no process maps now.
    takes_turns: bool,
    rank: Rank,
    /// Endpoints of this library that are set already or failed.
    done: usize,
    endpoints: Vec<AttachEndpoint>,
    /// How many of them go into one link.
    link: usize,
}

/// Libraries in use before the others, then small before large.
type Rank = (std::cmp::Reverse<usize>, usize, AttachObjectId);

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

/// All links of `first`, with one of `waiting` after every third.
fn share(first: Vec<Link>, waiting: Vec<Link>) -> Vec<Link> {
    let mut out = Vec::with_capacity(first.len() + waiting.len());
    let (mut first, mut waiting) = (first.into_iter(), waiting.into_iter());
    loop {
        let before = out.len();
        out.extend(first.by_ref().take(LINKS_BEFORE_A_TURN));
        out.extend(waiting.next());
        if out.len() == before {
            return out;
        }
    }
}

/// The small libraries in use one after the other, the rest in turns beside
/// them. Each of those gets a link before one of them gets all of its links,
/// the one with the least done first: so all move on, also when a pass has
/// time for few of them.
fn in_turns(mut libraries: Vec<WaitingLibrary>) -> Vec<Link> {
    libraries.sort_by_key(|library| library.rank);
    let (mut later, small): (Vec<_>, Vec<_>) = libraries
        .into_iter()
        .partition(|library| library.takes_turns);
    let mut turns: Vec<(usize, Rank, Link)> = Vec::with_capacity(later.len());
    for library in &mut later {
        let rest = library
            .endpoints
            .split_off(library.link.clamp(1, library.endpoints.len()));
        let link = std::mem::replace(&mut library.endpoints, rest);
        turns.push((library.done, library.rank, link));
    }
    turns.sort_by_key(|(done, rank, _)| (*done, *rank));
    let turns = turns.into_iter().map(|(_, _, link)| link);
    let rest = later.into_iter().flat_map(WaitingLibrary::into_links);
    share(
        small
            .into_iter()
            .flat_map(WaitingLibrary::into_links)
            .collect(),
        turns.chain(rest).collect(),
    )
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
    /// The user named this library (`--manifest`, `--prearm-module`): its
    /// hooks come first. With `--module` only the named libraries are read at
    /// all, so there is nothing to put first.
    pub(crate) fn put_first(&mut self, module: &AttachModuleKey) {
        let Some(ModuleMembers::Known(members)) = self.module_members(module) else {
            return;
        };
        let objects: Vec<AttachObjectId> = members
            .iter()
            .filter_map(|id| self.endpoint(*id))
            .map(|endpoint| endpoint.object)
            .collect();
        self.named.extend(objects);
    }

    /// The one order in which waiting endpoints get their hooks; the capture
    /// keeps it link by link. First the libraries the user named, then the
    /// others. Among each: the small ones that processes map, most mapped
    /// first and then by size (by size alone with single links, where the
    /// number of processes does not matter). Large ones and those nobody maps
    /// now do not wait for the end: they get every fourth link, as do all
    /// others beside the named ones. Endpoints of one library stay in ID
    /// order; those no admitted module claims count as a large library.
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
        let (mut named, mut others) = (Vec::new(), Vec::new());
        for ((object, size), mut endpoints) in waiting {
            endpoints.sort_by_key(|endpoint| endpoint.id);
            let (mappers, unused) = match self.mappers(object) {
                MapperEstimate::System(count) => (count, count == 0),
                MapperEstimate::ScopeLimited | MapperEstimate::Unknown => (0, false),
            };
            let (use_rank, link) = match backend {
                AttachBackend::Multi => (mappers, multi_link_sites(self.mappers(object), None)),
                AttachBackend::Singles => (mappers.min(1), 1),
            };
            let all = known.get(&object).copied().unwrap_or(0);
            let library = WaitingLibrary {
                takes_turns: unused || size > SMALL_LIBRARY_ENDPOINTS,
                rank: (std::cmp::Reverse(use_rank), size, object),
                done: all.saturating_sub(waiting_of[&object]),
                endpoints,
                link,
            };
            if self.named.contains(&object) {
                named.push(library);
            } else {
                others.push(library);
            }
        }
        let ordered = share(in_turns(named), in_turns(others));
        for (place, endpoint) in endpoints.iter_mut().zip(ordered.into_iter().flatten()) {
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
