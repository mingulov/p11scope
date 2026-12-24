//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The process-view number and the one allocator of its values.
//!
//! The engine's view table holds one [`ViewIdAllocator`] and mints every
//! number through it. The other ways to make one are the named ones on
//! [`ProcessViewId`], for views whose number the table did not mint.

use std::collections::BTreeSet;

use anyhow::{Result, anyhow, bail};

/// Capture-local process-generation identity. It is deliberately unrelated to the
/// numeric PID and is never serialized.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProcessViewId(u32);

impl ProcessViewId {
    /// A view opened on its own, before or without a capture's table. It is
    /// the table's first number: a capture that takes such a view over keeps
    /// the number and mints after it.
    pub const ALONE: Self = Self(0);

    /// Numbers no allocation reaches, for rows that no open view stands
    /// behind.
    pub const TOP: Self = Self(u32::MAX);
    pub const RUN_LEARNED: Self = Self(u32::MAX - 1);
    pub const CARRIED: Self = Self(u32::MAX - 2);

    /// The view of the `index`th process of one inspection, which holds no
    /// table. It can make any number, so clippy refuses it in the app
    /// outside the inspections that hold no table (clippy.toml).
    pub const fn at_index(index: u32) -> Self {
        Self(index)
    }

    pub const fn get(self) -> u32 {
        self.0
    }

    /// Any number, for tests. No shipped build has it, and clippy refuses it
    /// where `--all-targets` turns the feature on for the app (clippy.toml).
    #[cfg(any(test, feature = "test-hook"))]
    pub const fn for_test(number: u32) -> Self {
        Self(number)
    }
}

/// Process-view ID allocator: the four `Engine` fields as one state machine.
///
/// `next` is the next fresh ID to mint; `retired` is the free list of
/// retired IDs in release order; `held` holds the retired IDs the free
/// list cannot hand out because a committed row still names them;
/// `named` holds every view a committed row currently names. Initial
/// state mirrors `Engine::empty`: `next` starts at 0, the free list and
/// both sets start empty.
///
/// The admission ceiling (`--max-scan-pids`) is deliberately not a
/// fifth field: it belongs to the turnover component, and discovery
/// reassigns it after construction, so a stored copy would go stale.
/// Every call that enforces it (`mint`, `allocate`, `retain`) takes the
/// current value as an argument instead, read once per call exactly
/// like the old code reads `self.max_scan_pids`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewIdAllocator {
    /// Next fresh ID to mint (was `Engine::next_view_id`).
    next: u32,
    /// Retired IDs available for reuse, in release order, each at most
    /// once (was `Engine::retired_view_ids`).
    retired: Vec<u32>,
    /// Retired IDs a committed row still names, unavailable for reuse
    /// (was `Engine::held_view_ids`).
    held: BTreeSet<u32>,
    /// Every view a committed row currently names (was
    /// `Engine::named_view_ids`).
    named: BTreeSet<u32>,
}

/// A retired ID that was reusable when issued.
///
/// Only [`ViewIdAllocator::retire_checked`],
/// [`ViewIdAllocator::retire_rowless`] and the private peek return it,
/// and only the private [`ViewIdAllocator::reuse`] consumes it. The
/// token is single-use and non-`Copy`: `reuse` re-proves availability
/// at handout and refuses in every build — not just debug — when the
/// ID is already handed out or currently held, so a duplicated,
/// already-consumed or refresh-staled token can never mint a second
/// live view or defeat the holdback.
#[derive(Debug, PartialEq, Eq)]
pub struct RetiredId(u32);

impl RetiredId {
    /// The retired ID value this token was issued for.
    #[cfg(test)]
    fn id(&self) -> u32 {
        self.0
    }
}

/// Why a reuse token was refused at handout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReuseRefused {
    /// The ID is not on the free list: already handed out, or never
    /// retired under this token.
    Absent { id: u32 },
    /// The ID is on the free list but a committed row names it.
    Held { id: u32 },
}

impl ViewIdAllocator {
    /// Empty allocator, like the ID state of a fresh `Engine::empty`.
    // No `Default`: clippy.toml refuses `new` outside the view table, and a
    // `default` would be a second way to the same thing.
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self {
            next: 0,
            retired: Vec::new(),
            held: BTreeSet::new(),
            named: BTreeSet::new(),
        }
    }

    /// Mint one fresh ID past every retired one.
    ///
    /// This is the mint tail of `allocate_view_id_inner`
    ///: at or past `ceiling` it refuses
    /// with the same text, and the ID space ends with the same text;
    /// a refusal burns nothing. The caller passes the current
    /// `--max-scan-pids` value at each call.
    pub fn mint(&mut self, ceiling: usize) -> Result<ProcessViewId> {
        if self.next as usize >= ceiling {
            bail!("capture process-view capacity {ceiling} is exhausted");
        }
        let id = ProcessViewId(self.next);
        self.next = self
            .next
            .checked_add(1)
            .ok_or_else(|| anyhow!("process view ID space exhausted"))?;
        Ok(id)
    }

    /// Peek the ID a reuse would hand out, without removing it.
    ///
    /// This is the old `rposition` pick:
    /// last-in-first-out among the retired IDs no committed row names.
    /// Held IDs stay on the free list.
    fn next_reusable(&self) -> Option<RetiredId> {
        self.retired
            .iter()
            .rposition(|id| !self.held.contains(id))
            .map(|index| RetiredId(self.retired[index]))
    }

    /// Hand out a retired ID whose token is still valid.
    ///
    /// Availability is re-proved at handout, in every build: a held ID
    /// is refused without touching any set, and an ID that already
    /// left the free list is refused too. On success the ID leaves the
    /// free list (order of the rest is preserved, like the old
    /// `remove(index)`) and leaves the held set, which is a no-op by
    /// construction since held IDs are refused above.
    fn reuse(&mut self, retired: RetiredId) -> Result<ProcessViewId, ReuseRefused> {
        let id = retired.0;
        if self.held.contains(&id) {
            return Err(ReuseRefused::Held { id });
        }
        let Some(index) = self.retired.iter().rposition(|value| *value == id) else {
            return Err(ReuseRefused::Absent { id });
        };
        self.retired.remove(index);
        self.held.remove(&id);
        Ok(ProcessViewId(id))
    }

    /// Hand out one ID: reuse the last available retired ID, else mint.
    ///
    /// This is the plain path of `allocate_view_id_inner`
    ///: with every free ID held it falls
    /// through to minting exactly as on exhaustion. The inventory
    /// branch stays on `Engine`. The caller passes the current
    /// `--max-scan-pids` value at each call. The peek just proved the
    /// ID listed and unheld with no mutation between, so the handout
    /// succeeds; a refusal there falls through to minting rather than
    /// handing out a wrong ID.
    pub fn allocate(&mut self, ceiling: usize) -> Result<ProcessViewId> {
        if let Some(token) = self.next_reusable()
            && let Ok(id) = self.reuse(token)
        {
            return Ok(id);
        }
        self.mint(ceiling)
    }

    /// Retire an ID onto the free list with its holdback verdict.
    ///
    /// This is the free-list tail of `release_view_id` for a capture
    /// that has committed rows: the push
    /// skips when present, so a double release never lists the ID
    /// twice — but the holdback verdict still applies on every call,
    /// duplicate or not, so an ID listed while rowless is held once a
    /// row names it again. The caller maintains the named set (the
    /// lazy refresh stays at the call site with the module table);
    /// the per-release table cleanup stays on `Engine` too. A
    /// capability is issued only for a fresh, unheld retirement: a
    /// duplicate or held retirement lists (or keeps listed) the ID
    /// but yields no token.
    pub fn retire_checked(&mut self, id: ProcessViewId) -> Option<RetiredId> {
        let already_retired = self.retired.contains(&id.0);
        if !already_retired {
            self.retired.push(id.0);
        }
        if self.named.contains(&id.0) {
            self.held.insert(id.0);
        }
        if already_retired || self.held.contains(&id.0) {
            return None;
        }
        Some(RetiredId(id.0))
    }

    /// Retire an ID onto the free list without consulting the named set.
    ///
    /// This is the free-list tail of `release_view_id` for a capture
    /// with no committed rows: the old code
    /// skips the verdict entirely there, so even a stale named entry
    /// holds nothing. Like `retire_checked`, a duplicate retirement
    /// lists nothing new and yields no token.
    pub fn retire_rowless(&mut self, id: ProcessViewId) -> Option<RetiredId> {
        if self.retired.contains(&id.0) {
            return None;
        }
        self.retired.push(id.0);
        Some(RetiredId(id.0))
    }

    /// Advance the mint floor past a retained ID.
    ///
    /// This is the plain path of `retain_view_id`
    ///: at or past `ceiling` it refuses
    /// with the same text, the floor only ever advances, and the ID
    /// space ends with the same text. The inventory branch stays on
    /// `Engine`. The caller passes the current `--max-scan-pids` value
    /// at each call.
    pub fn retain(&mut self, id: ProcessViewId, ceiling: usize) -> Result<()> {
        if id.0 as usize >= ceiling {
            bail!("capture process-view capacity {ceiling} is exhausted");
        }
        let next =
            id.0.checked_add(1)
                .ok_or_else(|| anyhow!("process view ID space exhausted"))?;
        self.next = self.next.max(next);
        Ok(())
    }

    /// Rebuild the held and named sets from the committed rows.
    ///
    /// This is the set rebuild of `refresh_held_view_ids`
    /// without the commit-epoch cache clear,
    /// which stays on `Engine`: every retired ID the new named set
    /// still names stays held, the rest become available again.
    pub fn refresh(&mut self, named: BTreeSet<u32>) {
        self.held = self
            .retired
            .iter()
            .copied()
            .filter(|id| named.contains(id))
            .collect();
        self.named = named;
    }

    /// Retired IDs the free list cannot hand out right now.
    ///
    /// This is `held_view_id_count`.
    pub fn held_count(&self) -> usize {
        self.held.len()
    }

    /// Next fresh ID to mint.
    pub fn next(&self) -> u32 {
        self.next
    }

    /// Retired IDs, in release order.
    pub fn retired(&self) -> &[u32] {
        &self.retired
    }

    /// Retired IDs a committed row still names.
    pub fn held(&self) -> &BTreeSet<u32> {
        &self.held
    }

    /// Views a committed row currently names.
    pub fn named(&self) -> &BTreeSet<u32> {
        &self.named
    }

    /// Seed the mint floor from another crate's test.
    #[cfg(feature = "test-hook")]
    pub fn set_next(&mut self, next: u32) {
        self.next = next;
    }

    /// Forget the holdback from another crate's test (a stale set).
    #[cfg(feature = "test-hook")]
    pub fn clear_held(&mut self) {
        self.held.clear();
    }

    /// Add a stale named view from another crate's test.
    #[cfg(feature = "test-hook")]
    pub fn insert_named(&mut self, id: u32) {
        self.named.insert(id);
    }
}

#[cfg(test)]
mod tests;
