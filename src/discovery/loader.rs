//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[cfg(test)]
use p11scope_ebpf_common::{LOADER_CONTEXT_ID_MASK, valid_loader_cookie};
use p11scope_ebpf_common::{
    LOADER_STATE_ABSENT_SENTINEL, LOADER_STATE_PRESENT, LOADER_STATE_SHIFT,
};
use p11scope_manifest::elf::SymbolFact;
use p11scope_manifest::maps::MapEntry;

use crate::attach::monotonic_ns;
use crate::discovery::identity::{PinnedObjectId, PinnedObjects};
use crate::process::ProcessViewId;

use super::loader_lifetime::{
    LoaderToken, decode_loader_cookie as decode_token_cookie, loader_attach_cookie,
};

pub(crate) const MAX_LOADER_CONTEXTS: usize = 256;
/// Loader contexts held for the owned direct child's exec chain: under
/// owned runs, non-child member arms refuse at
/// `MAX_LOADER_CONTEXTS - OWNED_CHILD_CONTEXT_RESERVE` so the child's
/// own re-arms after exec never lose the last contexts to descendant
/// churn. The refusal names the reserve
/// ([`LOADER_CHILD_RESERVE_REASON`]), not the exhaustion.
pub(crate) const OWNED_CHILD_CONTEXT_RESERVE: usize = 8;
/// Finite reason when no loader context is available: the registry is
/// full.
pub(crate) const LOADER_CAPACITY_EXHAUSTED_REASON: &str =
    "loader context capacity 256 is exhausted";
/// Finite reason for an owned run's descendant arm refused at the
/// reserve line: contexts remain, but only for the direct child, so the
/// gap names the reserve instead of reading as total exhaustion.
pub(crate) const LOADER_CHILD_RESERVE_REASON: &str = "loader contexts 249-256 are reserved for the run's own command; a descendant arm past 248 was refused";
/// Generation pinned by the pre-reuse token adapter: production allocation
/// issues each context exactly once and never recycles storage, so every
/// allocated context is its slot's first incarnation.
// Staged until reuse activation wires the adapter; only tests use it now.
#[allow(dead_code)]
pub(crate) const LOADER_ADAPTER_GENERATION: u32 = 1;
const MIN_STATE_DELTA: i64 = -(1_i64 << 54);
const MAX_STATE_DELTA: i64 = (1_i64 << 54) - 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LoaderContextId(u16);

impl LoaderContextId {
    pub(crate) fn get(self) -> u16 {
        self.0
    }

    #[cfg(test)]
    fn case_id(self) -> u8 {
        (self.0 - 1) as u8
    }

    pub(crate) fn from_case_id(case_id: u8) -> Self {
        Self(u16::from(case_id) + 1)
    }

    /// An attach-owner identity for export hooks a manifest located in a
    /// process that has no armable loader (a statically linked program).
    /// It lives above the registry's `1..=MAX_LOADER_CONTEXTS` ids, so it
    /// never names a registry context, a loader cookie or a loader record.
    pub(crate) fn view_owned(index: u16) -> Option<Self> {
        (MAX_LOADER_CONTEXTS as u16 + 1)
            .checked_add(index)
            .map(Self)
    }
}

pub(crate) fn encode_loader_cookie(
    context_id: u16,
    state_delta: Option<i64>,
) -> Result<u64, String> {
    if !(1..=MAX_LOADER_CONTEXTS as u16).contains(&context_id) {
        return Err(format!("loader context id {context_id} is outside 1..=256"));
    }
    let case_id = u64::from(context_id - 1);
    match state_delta {
        None => Ok((LOADER_STATE_ABSENT_SENTINEL << LOADER_STATE_SHIFT) | case_id),
        Some(delta) if (MIN_STATE_DELTA..=MAX_STATE_DELTA).contains(&delta) => {
            Ok(((delta as u64) << LOADER_STATE_SHIFT) | LOADER_STATE_PRESENT | case_id)
        }
        Some(delta) => Err(format!(
            "loader state delta {delta} does not fit signed 55 bits"
        )),
    }
}

#[cfg(test)]
fn decode_loader_cookie(cookie: u64) -> Result<(LoaderContextId, Option<i64>), String> {
    if !valid_loader_cookie(cookie) {
        return Err(format!("invalid loader cookie {cookie:#x}"));
    }
    let context = LoaderContextId((cookie & LOADER_CONTEXT_ID_MASK) as u16 + 1);
    let delta =
        (cookie & LOADER_STATE_PRESENT != 0).then_some((cookie as i64) >> LOADER_STATE_SHIFT);
    Ok((context, delta))
}

#[derive(Debug, Clone)]
pub(crate) struct LoaderContextSpec {
    pub(crate) view: ProcessViewId,
    pub(crate) loader: PinnedObjectId,
    /// Existing-view contexts freeze a mapped range. A direct-ELF pre-exec
    /// context deliberately leaves the future load base unbound and validates
    /// the actual mapping from the first record instead.
    pub(crate) mapping: Option<MapEntry>,
    pub(crate) hook: SymbolFact,
    pub(crate) state_address: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoaderContextState {
    Prepared,
    Attached,
    Tombstoned,
}

#[derive(Debug, Clone)]
pub(crate) struct LoaderContext {
    pub(crate) spec: LoaderContextSpec,
    pub(crate) cookie: u64,
    expected_hook_ip: Option<u64>,
    state: LoaderContextState,
    pub(crate) was_attached: bool,
    pub(crate) earliest_hit_ns: Option<u64>,
    /// This incarnation's start in the host timebase (the BPF
    /// ktime the records carry: [`host_monotonic_ns`] translates
    /// the observer's timens monotonic offset out of its
    /// `CLOCK_MONOTONIC` reading, and reuse fails closed when the
    /// offset is unknown), set only when reusing a retired slot:
    /// the hit boundary rejects records predating it, so a retired
    /// incarnation's in-flight records can never validate against
    /// (or corrupt the clock of) the slot's new incarnation. First
    /// incarnations (`None`) predate no records and take every
    /// timestamp the other checks admit. One known window stays
    /// open: the stamp is taken at preflight but installed at
    /// prepare, so a hook firing between the two with matching
    /// identity validates against the new life.
    pub(crate) incarnation_start_ns: Option<u64>,
}

#[derive(Debug)]
pub(crate) struct PreparedLoaderContext {
    id: LoaderContextId,
    context: LoaderContext,
}

impl PreparedLoaderContext {
    pub(crate) fn cookie(&self) -> u64 {
        self.context.cookie
    }
}

/// The observer's monotonic reading translated into the host
/// timebase the BPF hook timestamps (`bpf_ktime_get_ns`) carry:
/// `CLOCK_MONOTONIC` inside a time namespace reads host time plus
/// that namespace's monotonic offset, so the offset from
/// `/proc/self/timens_offsets` subtracts back out. Unknown in
/// every shape that cannot prove the offset: missing timens
/// files, a process that has not entered its children's namespace
/// (the offsets file then names the children's offset, not its
/// own), a malformed or duplicated monotonic line, a failed clock
/// read, or a translation outside the host clock's range. Callers
/// fail closed on `None`.
fn host_monotonic_ns_with(
    active: Option<&std::path::PathBuf>,
    children: Option<&std::path::PathBuf>,
    offsets: Option<&str>,
    clock_ns: Option<u64>,
) -> Option<u64> {
    let (Some(active), Some(children), Some(offsets), Some(clock_ns)) =
        (active, children, offsets, clock_ns)
    else {
        return None;
    };
    if active != children {
        return None;
    }
    let offset_ns = monotonic_timens_offset_ns(offsets)?;
    u64::try_from(i128::from(clock_ns) - offset_ns).ok()
}

/// The one monotonic offset in a `timens_offsets` body, in
/// nanoseconds: exactly one `monotonic <sec> <nsec>` line with no
/// extra fields, in the kernel's canonical normalized-timespec
/// form (any signed `sec`, `0 <= nsec < 1e9`; negative offsets
/// carry into `sec`, e.g. `-1 500000000` is -0.5 s). A
/// non-canonical sub-second field is an unknown offset and fails
/// closed, like every other malformed shape.
fn monotonic_timens_offset_ns(offsets: &str) -> Option<i128> {
    let mut monotonic = None;
    for line in offsets.lines() {
        let mut fields = line.split_whitespace();
        if fields.next() != Some("monotonic") {
            continue;
        }
        if monotonic.is_some() {
            return None;
        }
        let (Some(sec), Some(nsec)) = (fields.next(), fields.next()) else {
            return None;
        };
        if fields.next().is_some() {
            return None;
        }
        let (Ok(sec), Ok(nsec)) = (sec.parse::<i64>(), nsec.parse::<i64>()) else {
            return None;
        };
        if !(0..1_000_000_000).contains(&nsec) {
            return None;
        }
        monotonic = Some(i128::from(sec) * 1_000_000_000 + i128::from(nsec));
    }
    monotonic
}

/// [`host_monotonic_ns_with`] over this process's own timens files
/// and clock: the production reuse-stamp source.
fn host_monotonic_ns() -> Option<u64> {
    let active = std::fs::read_link("/proc/self/ns/time").ok();
    let children = std::fs::read_link("/proc/self/ns/time_for_children").ok();
    let offsets = std::fs::read_to_string("/proc/self/timens_offsets").ok();
    host_monotonic_ns_with(
        active.as_ref(),
        children.as_ref(),
        offsets.as_deref(),
        monotonic_ns(),
    )
}

pub(crate) struct LoaderRegistry {
    /// Heap slot table: 256 entries (~43 KiB) that must never sit in a
    /// construction frame. `Engine`/`InventoryCoordinator` move by value
    /// through deep `new` chains on small stacks, and every by-value
    /// copy would carry this table.
    contexts: Box<[Option<LoaderContext>; MAX_LOADER_CONTEXTS]>,
    /// High-water id mark: fresh arms take `high_water + 1` while it
    /// stays below the cap, so ids march monotonically in the common
    /// case; freed slots below it recycle only under pressure (when
    /// no fresh id remains), which also maximizes the drain interval
    /// between a retirement and its slot's reuse.
    high_water: usize,
    discovery_truncated: u64,
    context_failures: u64,
    /// The reuse-stamp source, in the host timebase. Production
    /// is [`host_monotonic_ns`]; tests inject translated stamps.
    host_stamp: fn() -> Option<u64>,
    #[cfg(test)]
    attempt_ledger: std::cell::RefCell<AttemptLedger>,
}

impl Default for LoaderRegistry {
    fn default() -> Self {
        // Fill on the heap: `Box::new(from_fn(..))` would still build the
        // table on this frame before moving it into the box.
        let contexts: Box<[Option<LoaderContext>; MAX_LOADER_CONTEXTS]> =
            vec![Option::<LoaderContext>::None; MAX_LOADER_CONTEXTS]
                .into_boxed_slice()
                .try_into()
                .expect("loader slot table holds exactly MAX_LOADER_CONTEXTS entries");
        Self {
            contexts,
            high_water: 0,
            discovery_truncated: 0,
            context_failures: 0,
            host_stamp: host_monotonic_ns,
            #[cfg(test)]
            attempt_ledger: std::cell::RefCell::new(AttemptLedger::default()),
        }
    }
}

impl LoaderRegistry {
    /// Computes every finite context/cookie requirement without changing registry state.
    pub(crate) fn preflight(
        &self,
        spec: LoaderContextSpec,
    ) -> Result<PreparedLoaderContext, String> {
        #[cfg(test)]
        let pending = self.take_pending_attempt();
        #[cfg(test)]
        let view = spec.view;
        let result = self.preflight_checked(spec);
        #[cfg(test)]
        self.push_attempt(
            LoaderAttemptKind::Preflight,
            pending,
            Some(view),
            result.as_ref().ok().map(|prepared| prepared.id),
            result.as_ref().err().cloned(),
        );
        result
    }

    /// Lowest freed slot (removed or tombstoned-but-unremoved),
    /// if any. Consulted only under pressure (no fresh id remains);
    /// only 256 live contexts exhaust the registry.
    fn free_slot(&self) -> Option<usize> {
        (0..self.high_water).find(|index| match &self.contexts[*index] {
            None => true,
            Some(context) => context.state == LoaderContextState::Tombstoned,
        })
    }

    fn preflight_checked(&self, spec: LoaderContextSpec) -> Result<PreparedLoaderContext, String> {
        // Fresh ids while any remain (monotonic common case); freed
        // slots recycle only under pressure.
        let index = if self.high_water < MAX_LOADER_CONTEXTS {
            self.high_water
        } else {
            match self.free_slot() {
                Some(index) => index,
                None => return Err(LOADER_CAPACITY_EXHAUSTED_REASON.into()),
            }
        };
        let expected_hook_ip = spec
            .mapping
            .as_ref()
            .map(|mapping| expected_hook_ip(mapping, spec.hook.file_offset))
            .transpose()?;
        let state_delta = spec
            .state_address
            .map(|state| signed_delta(state, spec.hook.virtual_address))
            .transpose()?;
        let id = LoaderContextId((index + 1) as u16);
        let cookie = encode_loader_cookie(id.get(), state_delta)?;
        // Reusing a retired slot stamps the new incarnation so the hit
        // boundary can refuse the old life's in-flight records; first
        // incarnations predate no records. Every slot below the
        // high-water mark is a prior life — removed (`None`) no less
        // than tombstoned — while fresh ids land exactly on it, so
        // the mark itself is the reuse test. The stamp is read in
        // the host timebase the records carry; without a provable
        // host reading (a failed clock or an unknown timens offset)
        // staleness would be unverifiable, so the reuse fails closed
        // instead of arming an unprovable slot.
        let reusing_retired = index < self.high_water;
        let incarnation_start_ns = if reusing_retired {
            Some((self.host_stamp)().ok_or_else(|| {
                "host monotonic clock unavailable (time-namespace offset unknown); \
                 the loader incarnation cannot be stamped"
                    .to_string()
            })?)
        } else {
            None
        };
        Ok(PreparedLoaderContext {
            id,
            context: LoaderContext {
                spec,
                cookie,
                expected_hook_ip,
                state: LoaderContextState::Prepared,
                was_attached: false,
                earliest_hit_ns: None,
                incarnation_start_ns,
            },
        })
    }

    /// Commits a successfully preflighted context. In this single-threaded registry,
    /// any failure here is an internal lifecycle invariant, not an ordinary refusal.
    pub(crate) fn prepare(
        &mut self,
        prepared: PreparedLoaderContext,
    ) -> Result<LoaderContextId, String> {
        #[cfg(test)]
        let pending = self.take_pending_attempt();
        #[cfg(test)]
        let view = prepared.context.spec.view;
        let result = self.prepare_checked(prepared);
        #[cfg(test)]
        {
            let (context_id, refusal) = match &result {
                Ok(id) => (Some(*id), None),
                Err(reason) => (None, Some(reason.clone())),
            };
            self.push_attempt(
                LoaderAttemptKind::Prepare,
                pending,
                Some(view),
                context_id,
                refusal,
            );
        }
        result
    }

    fn prepare_checked(
        &mut self,
        prepared: PreparedLoaderContext,
    ) -> Result<LoaderContextId, String> {
        let id = prepared.id;
        let index = usize::from(id.get().saturating_sub(1));
        let slot_free = self.contexts.get(index).is_some_and(|slot| match slot {
            None => true,
            Some(context) => context.state == LoaderContextState::Tombstoned,
        });
        if index >= MAX_LOADER_CONTEXTS || !slot_free {
            return Err("preflighted loader context no longer matches registry state".into());
        }
        self.contexts[index] = Some(prepared.context);
        self.high_water = self.high_water.max(index + 1);
        Ok(id)
    }

    pub(crate) fn record_preflight_failure(&mut self) {
        if self.high_water == MAX_LOADER_CONTEXTS && self.free_slot().is_none() {
            self.discovery_truncated = self.discovery_truncated.saturating_add(1);
        }
    }

    pub(crate) fn context(&self, id: LoaderContextId) -> Option<&LoaderContext> {
        self.contexts.get(usize::from(id.get() - 1))?.as_ref()
    }

    pub(crate) fn is_tombstoned(&self, id: LoaderContextId) -> bool {
        self.context(id)
            .is_some_and(|context| context.state == LoaderContextState::Tombstoned)
    }

    pub(crate) fn attached_contexts(
        &self,
    ) -> impl Iterator<Item = (LoaderContextId, &LoaderContext)> {
        self.contexts
            .iter()
            .enumerate()
            .filter_map(|(index, context)| {
                context
                    .as_ref()
                    .filter(|context| context.state == LoaderContextState::Attached)
                    .map(|context| (LoaderContextId((index + 1) as u16), context))
            })
    }

    fn context_mut(&mut self, id: LoaderContextId) -> Result<&mut LoaderContext, String> {
        self.contexts
            .get_mut(usize::from(id.get().saturating_sub(1)))
            .and_then(Option::as_mut)
            .ok_or_else(|| format!("loader context {} is not active", id.get()))
    }

    pub(crate) fn mark_attached(&mut self, id: LoaderContextId) -> Result<(), String> {
        let context = self.context_mut(id)?;
        if context.state != LoaderContextState::Prepared {
            return Err(format!("loader context {} is not prepared", id.get()));
        }
        context.state = LoaderContextState::Attached;
        context.was_attached = true;
        Ok(())
    }

    pub(crate) fn tombstone(&mut self, id: LoaderContextId) -> Result<(), String> {
        let context = self.context_mut(id)?;
        if context.state != LoaderContextState::Attached {
            return Err(format!("loader context {} is not attached", id.get()));
        }
        context.state = LoaderContextState::Tombstoned;
        Ok(())
    }

    pub(crate) fn cancel_prepared(&mut self, id: LoaderContextId) -> Result<(), String> {
        let context = self.context_mut(id)?;
        if context.state != LoaderContextState::Prepared {
            return Err(format!("loader context {} is not prepared", id.get()));
        }
        context.state = LoaderContextState::Tombstoned;
        Ok(())
    }

    pub(crate) fn remove(&mut self, id: LoaderContextId) -> Result<(), String> {
        #[cfg(test)]
        let pending = self.take_pending_attempt();
        #[cfg(test)]
        let view = self.context(id).map(|context| context.spec.view);
        let result = self.remove_checked(id);
        #[cfg(test)]
        {
            let (context_id, refusal) = match &result {
                Ok(()) => (Some(id), None),
                Err(reason) => (None, Some(reason.clone())),
            };
            self.push_attempt(
                LoaderAttemptKind::Remove,
                pending,
                view,
                context_id,
                refusal,
            );
        }
        result
    }

    fn remove_checked(&mut self, id: LoaderContextId) -> Result<(), String> {
        let index = usize::from(id.get().saturating_sub(1));
        let context = self
            .contexts
            .get(index)
            .and_then(Option::as_ref)
            .ok_or_else(|| format!("loader context {} is not active", id.get()))?;
        if context.state != LoaderContextState::Tombstoned {
            return Err(format!("loader context {} is not tombstoned", id.get()));
        }
        self.contexts[index] = None;
        Ok(())
    }

    pub(crate) fn validate_hit(
        &mut self,
        case_id: u8,
        view: ProcessViewId,
        loader: PinnedObjectId,
        mapping: &MapEntry,
        hook_ip: u64,
        timestamp_ns: u64,
    ) -> Result<&LoaderContext, String> {
        let id = LoaderContextId(u16::from(case_id) + 1);
        self.validate_hit_in_state(
            id,
            LoaderContextState::Attached,
            view,
            loader,
            mapping,
            hook_ip,
            timestamp_ns,
        )
    }

    pub(crate) fn validate_terminal_hit(
        &mut self,
        id: LoaderContextId,
        view: ProcessViewId,
        loader: PinnedObjectId,
        mapping: &MapEntry,
        hook_ip: u64,
        timestamp_ns: u64,
    ) -> Result<&LoaderContext, String> {
        self.validate_hit_in_state(
            id,
            LoaderContextState::Tombstoned,
            view,
            loader,
            mapping,
            hook_ip,
            timestamp_ns,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "fixed loader-record identity boundary; grouping one caller shape adds boilerplate"
    )]
    fn validate_hit_in_state(
        &mut self,
        id: LoaderContextId,
        state: LoaderContextState,
        view: ProcessViewId,
        loader: PinnedObjectId,
        mapping: &MapEntry,
        hook_ip: u64,
        timestamp_ns: u64,
    ) -> Result<&LoaderContext, String> {
        let valid = self.context(id).is_some_and(|context| {
            // Stale-record proof at the hit boundary: on a reused slot,
            // a record that predates this incarnation belongs to the
            // slot's retired previous life and can never validate here,
            // so it can never corrupt the new earliest-hit time.
            // (Same-nanosecond ties accept; the corruption they could
            // cause is below clock granularity and therefore
            // meaningless.) First incarnations take every timestamp.
            context
                .incarnation_start_ns
                .is_none_or(|start| timestamp_ns >= start)
                && context.state == state
                && context.spec.view == view
                && context.spec.loader == loader
                && context
                    .spec
                    .mapping
                    .as_ref()
                    .is_none_or(|expected| expected == mapping)
                && context.expected_hook_ip.map_or_else(
                    || {
                        expected_hook_ip(mapping, context.spec.hook.file_offset).ok()
                            == Some(hook_ip)
                    },
                    |expected| expected == hook_ip,
                )
        });
        if !valid {
            self.context_failures = self.context_failures.saturating_add(1);
            return Err(format!(
                "loader context {} does not match this event",
                id.get()
            ));
        }
        let context = self.context_mut(id)?;
        context.earliest_hit_ns = Some(
            context
                .earliest_hit_ns
                .map_or(timestamp_ns, |earliest| earliest.min(timestamp_ns)),
        );
        Ok(context)
    }

    pub(crate) fn discovery_truncated(&self) -> u64 {
        self.discovery_truncated
    }

    /// Committed lifetime contexts: the owned-child reserve gates
    /// member arms against this, never against the 256 hard ceiling.
    /// Live contexts (prepared or attached): tombstoned and removed
    /// slots are recyclable pressure relief, not pressure. The
    /// child-reserve gate refuses churn on this count.
    pub(crate) fn allocated_contexts(&self) -> usize {
        self.contexts
            .iter()
            .filter(|slot| {
                matches!(slot, Some(context) if context.state != LoaderContextState::Tombstoned)
            })
            .count()
    }

    pub(crate) fn context_failures(&self) -> u64 {
        self.context_failures
    }

    pub(crate) fn reject_hit(&mut self) {
        self.context_failures = self.context_failures.saturating_add(1);
    }

    /// Whether any context slot names `view`, short-circuiting without
    /// allocating: the emptiness half of `ids_for_view` for budget-gated
    /// callers that must not pay for a collected list.
    pub(crate) fn has_context_for_view(&self, view: ProcessViewId) -> bool {
        self.contexts
            .iter()
            .filter_map(|context| context.as_ref())
            .any(|context| context.spec.view == view)
    }

    pub(crate) fn ids_for_view(&self, view: ProcessViewId) -> Vec<LoaderContextId> {
        self.contexts
            .iter()
            .enumerate()
            .filter_map(|(index, context)| {
                context
                    .as_ref()
                    .filter(|context| context.spec.view == view)
                    .map(|_| LoaderContextId((index + 1) as u16))
            })
            .collect()
    }

    pub(crate) fn contexts_missing_from(&self, pinned: &PinnedObjects) -> Vec<LoaderContextId> {
        self.contexts
            .iter()
            .enumerate()
            .filter_map(|(index, context)| {
                context
                    .as_ref()
                    .filter(|context| pinned.summary(context.spec.loader).is_none())
                    .map(|_| LoaderContextId((index + 1) as u16))
            })
            .collect()
    }
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LoaderAttemptOwner {
    Owned,
    Ambient,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LoaderAttemptKind {
    Preflight,
    Prepare,
    Remove,
}

#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LoaderAttempt {
    pub(crate) ordinal: usize,
    pub(crate) kind: LoaderAttemptKind,
    pub(crate) pid: Option<u32>,
    pub(crate) owner: Option<LoaderAttemptOwner>,
    pub(crate) view: Option<ProcessViewId>,
    pub(crate) context_id: Option<LoaderContextId>,
    pub(crate) refusal: Option<String>,
    pub(crate) truncated_delta: u64,
    pub(crate) failures_delta: u64,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LoaderPrepareReason {
    Initial,
    Rearm,
    Readmit,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy)]
struct PendingAttempt {
    pid: u32,
    owner: LoaderAttemptOwner,
    truncated_delta: u64,
    failures_delta: u64,
}

#[cfg(test)]
#[derive(Debug, Default)]
struct AttemptLedger {
    entries: Vec<LoaderAttempt>,
    pending: Option<PendingAttempt>,
}

#[cfg(test)]
impl LoaderRegistry {
    fn take_pending_attempt(&self) -> Option<PendingAttempt> {
        self.attempt_ledger.borrow_mut().pending.take()
    }

    fn push_attempt(
        &self,
        kind: LoaderAttemptKind,
        pending: Option<PendingAttempt>,
        view: Option<ProcessViewId>,
        context_id: Option<LoaderContextId>,
        refusal: Option<String>,
    ) {
        let mut ledger = self.attempt_ledger.borrow_mut();
        let ordinal = ledger.entries.len() + 1;
        let (pid, owner, truncated_delta, failures_delta) = match pending {
            Some(context) => (
                Some(context.pid),
                Some(context.owner),
                context.truncated_delta,
                context.failures_delta,
            ),
            None => (None, None, 0, 0),
        };
        ledger.entries.push(LoaderAttempt {
            ordinal,
            kind,
            pid,
            owner,
            view,
            context_id,
            refusal,
            truncated_delta,
            failures_delta,
        });
    }

    pub(crate) fn set_next_attempt(
        &self,
        pid: u32,
        owned: bool,
        truncated_delta: u64,
        failures_delta: u64,
    ) {
        let owner = if owned {
            LoaderAttemptOwner::Owned
        } else {
            LoaderAttemptOwner::Ambient
        };
        self.attempt_ledger.borrow_mut().pending = Some(PendingAttempt {
            pid,
            owner,
            truncated_delta,
            failures_delta,
        });
    }

    pub(crate) fn attempts(&self) -> Vec<LoaderAttempt> {
        self.attempt_ledger.borrow().entries.clone()
    }

    pub(crate) fn successful_prepare_count(&self) -> usize {
        self.attempt_ledger
            .borrow()
            .entries
            .iter()
            .filter(|entry| entry.kind == LoaderAttemptKind::Prepare && entry.refusal.is_none())
            .count()
    }

    pub(crate) fn prepare_reasons(&self) -> Vec<(usize, u32, LoaderPrepareReason)> {
        let ledger = self.attempt_ledger.borrow();
        let mut last_view: std::collections::HashMap<u32, ProcessViewId> =
            std::collections::HashMap::new();
        let mut reasons = Vec::new();
        for entry in ledger
            .entries
            .iter()
            .filter(|entry| entry.kind == LoaderAttemptKind::Prepare && entry.refusal.is_none())
        {
            let (Some(pid), Some(view)) = (entry.pid, entry.view) else {
                continue;
            };
            let reason = match last_view.get(&pid) {
                None => LoaderPrepareReason::Initial,
                Some(previous) if *previous == view => LoaderPrepareReason::Rearm,
                Some(_) => LoaderPrepareReason::Readmit,
            };
            last_view.insert(pid, view);
            reasons.push((entry.ordinal, pid, reason));
        }
        reasons
    }

    pub(crate) fn preflight_recorded(
        &mut self,
        spec: LoaderContextSpec,
        pid: u32,
        owned: bool,
        truncated_delta: u64,
        failures_delta: u64,
    ) -> Result<PreparedLoaderContext, String> {
        self.set_next_attempt(pid, owned, truncated_delta, failures_delta);
        self.preflight(spec)
    }

    pub(crate) fn prepare_recorded(
        &mut self,
        prepared: PreparedLoaderContext,
        pid: u32,
        owned: bool,
        truncated_delta: u64,
        failures_delta: u64,
    ) -> Result<LoaderContextId, String> {
        self.set_next_attempt(pid, owned, truncated_delta, failures_delta);
        self.prepare(prepared)
    }

    pub(crate) fn remove_recorded(
        &mut self,
        id: LoaderContextId,
        pid: u32,
        owned: bool,
        truncated_delta: u64,
        failures_delta: u64,
    ) -> Result<(), String> {
        self.set_next_attempt(pid, owned, truncated_delta, failures_delta);
        self.remove(id)
    }
}

// Staged pre-reuse token adapter: converts identities only, never delegates
// to the generation registry. Reuse activation wires it; until then only
// tests resolve through it.
#[allow(dead_code)]
impl LoaderRegistry {
    /// Token view of one allocated context. Generation is fixed at
    /// [`LOADER_ADAPTER_GENERATION`]; never-allocated and removed ids refuse
    /// without touching the registry.
    pub(crate) fn token_for(&self, id: LoaderContextId) -> Option<LoaderToken> {
        self.context(id)?;
        LoaderToken::new(LOADER_ADAPTER_GENERATION, (id.get() - 1) as u8)
    }

    /// Context view of one adapter token. Only generation-1 tokens for
    /// allocated storage resolve; every other token refuses.
    pub(crate) fn id_for_token(&self, token: LoaderToken) -> Option<LoaderContextId> {
        if token.generation() != LOADER_ADAPTER_GENERATION {
            return None;
        }
        let id = LoaderContextId::from_case_id(token.slot());
        self.context(id)?;
        Some(id)
    }

    /// T-L2c gate wire view: the attach cookie for one allocated context is
    /// exactly its adapter token bits. Never-allocated and removed ids
    /// refuse without touching the registry.
    pub(crate) fn attach_cookie_for(&self, id: LoaderContextId) -> Option<u64> {
        self.token_for(id).map(loader_attach_cookie)
    }

    /// T-L2c gate lookup view: only adapter token cookies for allocated
    /// storage resolve. Stale/foreign tokens, malformed cookies and
    /// old-format cookies refuse closed, except for the numeric twins in
    /// the collision set. Read as 40-bit `(generation << 8) | slot`
    /// tokens, every old-format absent cookie is a generation-2 token for
    /// its case slot, and every old-format present cookie with
    /// `0 <= delta < 2^31` is a generation-`2*delta+1` token for its case
    /// slot (even generations >= 4 have no old twin; negative or
    /// `>= 2^31` deltas overflow 40 bits and refuse). This adapter pins
    /// generation 1, so only the delta-0 twin resolves here, while its
    /// slot is allocated; the wider gate admits every generation and
    /// resolves every twin. The atomic cutover requires every old-format
    /// producer to drain first, not just delta-0 ones.
    pub(crate) fn id_for_attach_cookie(&self, cookie: u64) -> Option<LoaderContextId> {
        self.id_for_token(decode_token_cookie(cookie)?)
    }
}

fn expected_hook_ip(mapping: &MapEntry, hook_file_offset: u64) -> Result<u64, String> {
    if mapping.permissions[2] != b'x' || mapping.inode == 0 {
        return Err("loader hook mapping is not a file-backed executable mapping".into());
    }
    let hook_delta = hook_file_offset
        .checked_sub(mapping.file_offset)
        .ok_or_else(|| "loader hook file offset precedes its mapping".to_string())?;
    mapping
        .start
        .checked_add(hook_delta)
        .filter(|ip| *ip < mapping.end)
        .ok_or_else(|| "loader hook IP is outside its mapping".to_string())
}

fn signed_delta(address: u64, base: u64) -> Result<i64, String> {
    if address >= base {
        i64::try_from(address - base).map_err(|_| "loader state delta overflows i64".into())
    } else {
        let magnitude = base - address;
        let magnitude =
            i64::try_from(magnitude).map_err(|_| "loader state delta overflows i64".to_string())?;
        Ok(-magnitude)
    }
}

#[cfg(test)]
mod tests;
