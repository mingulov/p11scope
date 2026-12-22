//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! STAGED: no production caller; activation obligations in the internal staged-registry plan.
//! Staged L1 loader-lifetime token/generation model (G16).
//!
//! Pure userspace model of the loader transition's private identities,
//! finite charges and sealed retirement state machine: 40-bit
//! [`LoaderToken`] values with checked per-slot generations, exact export
//! descriptors with never-reused site ordinals, domain-sealed retirement
//! fences and reference-balanced cutoff/acknowledgement. The state machine
//! is `Prepared -> Active -> Closing -> ProducersQuiet -> Draining ->
//! Reclaimable`, with permanent quarantine on exhaustion or custody faults.
//!
//! This model enables no production reuse: production allocation stays on
//! [`super::super::loader::LoaderRegistry`]'s 256-context refusal path until L2/L3
//! land atomically. L2 binds the real BPF producer guards, maps and wire
//! transport to the cookie contract pinned here; L3 wires Engine queue/scan
//! accounting and link cleanup into the fence acknowledgement. Queued-work
//! references are split by the five owning queues so L3's wiring checklist
//! is explicit; export bindings carry the real (view, object, offset, hook,
//! ABI) tuple, and L2 seals its BPF/wire transport.

use std::sync::atomic::{AtomicU64, Ordering};

use scopekit_elf::{ElfAbi, SymbolFact};

use crate::discovery::identity::PinnedObjectId;
use crate::process::ProcessViewId;

mod errors;
mod retirement;
pub(crate) use self::errors::*;

/// Loader storage slots. Must equal the production registry bound: reuse
/// recycles storage, never identity.
pub(crate) const MAX_LIFETIME_SLOTS: usize = 256;
/// Per-incarnation site ordinals are nonzero and fit 24 bits.
pub(crate) const MAX_SITE_ORDINAL: u32 = 0x00ff_ffff;
/// Tokens are nonzero 40-bit `(generation << 8) | slot` values.
const TOKEN_BITS: u32 = 40;
const TOKEN_MAX: u64 = (1 << TOKEN_BITS) - 1;

/// Sealed Session/discovery-domain identity. Tokens and fences carry their
/// domain on every call; equal numeric tokens from another domain never
/// match. Each Session mints exactly one domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct LifetimeDomain(u64);

static NEXT_DOMAIN: AtomicU64 = AtomicU64::new(1);

impl LifetimeDomain {
    pub(crate) fn mint() -> Self {
        Self(NEXT_DOMAIN.fetch_add(1, Ordering::SeqCst))
    }
}

/// Opaque loader incarnation identity: `(generation << 8) | slot`.
/// Generation 0 is never issued; burned generations never wrap or roll back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct LoaderToken(u64);

impl LoaderToken {
    pub(crate) fn new(generation: u32, slot: u8) -> Option<Self> {
        if generation == 0 {
            return None;
        }
        Some(Self((u64::from(generation) << 8) | u64::from(slot)))
    }

    pub(crate) fn from_bits(bits: u64) -> Option<Self> {
        if bits == 0 || bits > TOKEN_MAX || (bits >> 8) == 0 {
            return None;
        }
        Some(Self(bits))
    }

    pub(crate) fn generation(self) -> u32 {
        (self.0 >> 8) as u32
    }

    pub(crate) fn slot(self) -> u8 {
        (self.0 & 0xff) as u8
    }

    pub(crate) fn bits(self) -> u64 {
        self.0
    }
}

/// Live phases of one incarnation. Storage states (free/reclaimable) are
/// reported through [`SlotView`], never as a token phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SlotPhase {
    Prepared,
    Active,
    Closing,
    ProducersQuiet,
    Draining,
    Quarantined,
}

/// Observable storage state of one slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SlotView {
    Free {
        generation: u32,
    },
    Reclaimable {
        generation: u32,
    },
    /// Its acknowledgement was refused; no successor is ever issued.
    Withheld {
        generation: u32,
    },
    Live {
        token: LoaderToken,
        phase: SlotPhase,
    },
}

/// The five owning queues whose references must all reach disposition
/// before a fence acknowledges. L3 charges each real queue here; H5's queue
/// owners transfer those references exactly once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum QueueKind {
    Collected,
    Pending,
    Deferred,
    TerminalBatch,
    SelectionHandoff,
}

impl QueueKind {
    const ALL: [QueueKind; 5] = [
        QueueKind::Collected,
        QueueKind::Pending,
        QueueKind::Deferred,
        QueueKind::TerminalBatch,
        QueueKind::SelectionHandoff,
    ];

    fn index(self) -> usize {
        match self {
            QueueKind::Collected => 0,
            QueueKind::Pending => 1,
            QueueKind::Deferred => 2,
            QueueKind::TerminalBatch => 3,
            QueueKind::SelectionHandoff => 4,
        }
    }
}

/// Identity tuple for one export site: owning view, pinned object, export
/// file offset, hook symbol and ABI. Matching is exact-tuple equality: a
/// retry reuses its descriptor, any field change mints a new one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ExportBinding {
    pub(crate) view: ProcessViewId,
    pub(crate) object: PinnedObjectId,
    pub(crate) file_offset: u64,
    pub(crate) hook: SymbolFact,
    pub(crate) abi: ElfAbi,
}

/// Driver-supplied drain observation: the shared consumer position and
/// whether a BUSY record from another writer still sits before the fence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ConsumerDrain {
    pub(crate) consumer: u64,
    pub(crate) busy_before_q: bool,
}

/// Local-prefix drain outcome. A foreign BUSY head is bounded Pending, not
/// the global drain's ungated-writer conclusion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PrefixOutcome {
    Pending(PendingReason),
    PrefixComplete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PendingReason {
    Draining,
    ForeignBusy,
}

/// Owned retirement cursor. Authority stays slot-side: every step
/// re-validates domain, token currency and phase, so a copied cursor can
/// never forge progress for a successor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LoaderRetirement {
    domain: LifetimeDomain,
    token: LoaderToken,
}

/// Session-minted retirement fence. Constructible only through
/// [`LifetimeRegistry::mint_fence`] after close, closed-zero and Q sampling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LoaderRetirementFence {
    domain: LifetimeDomain,
    token: LoaderToken,
    fence_q: u64,
}

/// Sealed reclamation receipt minted only by a successful acknowledgement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReclaimedSlot {
    slot: u8,
    retired_generation: u32,
}

impl ReclaimedSlot {
    pub(crate) fn slot(self) -> u8 {
        self.slot
    }

    pub(crate) fn retired_generation(self) -> u32 {
        self.retired_generation
    }
}

/// Immutable historical fact preserved at acknowledgement. Production
/// history retention follows the existing capture-history budgets (L3); the
/// model keeps the facts themselves immutable either way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HistoricalFact {
    token: LoaderToken,
    publication_arms: u64,
    useful_calls: u64,
}

impl HistoricalFact {
    pub(crate) fn token(self) -> LoaderToken {
        self.token
    }

    pub(crate) fn publication_arms(self) -> u64 {
        self.publication_arms
    }

    pub(crate) fn useful_calls(self) -> u64 {
        self.useful_calls
    }
}

#[derive(Debug)]
struct LiveDescriptor {
    cookie: u64,
    binding: ExportBinding,
    links_closed: bool,
}

#[derive(Debug)]
struct LiveSlot {
    token: LoaderToken,
    phase: SlotPhase,
    short_refs: u64,
    long_refs: u64,
    queued: [u64; 5],
    pending_scans: u64,
    site_high_water: u32,
    descriptors: Vec<LiveDescriptor>,
    fence_q: Option<u64>,
    prefix_complete: bool,
    cleanup: Option<bool>,
    publication_arms: u64,
    useful_calls: u64,
}

impl LiveSlot {
    fn new(token: LoaderToken) -> Self {
        Self {
            token,
            phase: SlotPhase::Prepared,
            short_refs: 0,
            long_refs: 0,
            queued: [0; 5],
            pending_scans: 0,
            site_high_water: 0,
            descriptors: Vec::new(),
            fence_q: None,
            prefix_complete: false,
            cleanup: None,
            publication_arms: 0,
            useful_calls: 0,
        }
    }
}

#[derive(Debug)]
enum Slot {
    Free { generation: u32 },
    Reclaimable { generation: u32 },
    Withheld { generation: u32 },
    Live(Box<LiveSlot>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingCharge {
    slot: u8,
    generation: u32,
}

/// Staged generation registry. Every method checks the domain first, then
/// token currency against the slot's current occupant, then the phase rule,
/// so stale references can never resolve to a successor.
#[derive(Debug)]
pub(crate) struct LifetimeRegistry {
    domain: LifetimeDomain,
    slots: [Slot; MAX_LIFETIME_SLOTS],
    descriptor_ceiling: u64,
    pending_charges: Vec<PendingCharge>,
    history: Vec<HistoricalFact>,
}

impl LifetimeRegistry {
    pub(crate) fn new(
        domain: LifetimeDomain,
        descriptor_ceiling: u64,
    ) -> Result<Self, LifetimeError> {
        if descriptor_ceiling == 0 {
            return Err(LifetimeError::InvalidCeiling);
        }
        Ok(Self {
            domain,
            slots: std::array::from_fn(|_| Slot::Free { generation: 0 }),
            descriptor_ceiling,
            pending_charges: Vec::new(),
            history: Vec::new(),
        })
    }

    pub(crate) fn domain(&self) -> LifetimeDomain {
        self.domain
    }

    /// At most `floor(D/2)` dynamic export descriptors, per the Session
    /// descriptor ceiling snapshot L3 supplies.
    pub(crate) fn max_descriptors(&self) -> usize {
        usize::try_from(self.descriptor_ceiling / 2).unwrap_or(usize::MAX)
    }

    /// Every live context in every phase, including retiring custody and
    /// permanent quarantine, and every withheld slot. Free and reclaimable storage is uncharged.
    pub(crate) fn charged_contexts(&self) -> usize {
        self.slots
            .iter()
            .filter(|slot| matches!(slot, Slot::Live(_) | Slot::Withheld { .. }))
            .count()
    }

    pub(crate) fn charged_descriptors(&self) -> usize {
        let live: usize = self
            .slots
            .iter()
            .filter_map(|slot| match slot {
                Slot::Live(context) => Some(context.descriptors.len()),
                _ => None,
            })
            .sum();
        live + self.pending_charges.len()
    }

    pub(crate) fn history(&self) -> &[HistoricalFact] {
        &self.history
    }

    pub(crate) fn pending_charges(&self) -> usize {
        self.pending_charges.len()
    }

    pub(crate) fn slot_state(&self, slot: u8) -> SlotView {
        match &self.slots[usize::from(slot)] {
            Slot::Free { generation } => SlotView::Free {
                generation: *generation,
            },
            Slot::Reclaimable { generation } => SlotView::Reclaimable {
                generation: *generation,
            },
            Slot::Withheld { generation } => SlotView::Withheld {
                generation: *generation,
            },
            Slot::Live(context) => SlotView::Live {
                token: context.token,
                phase: context.phase,
            },
        }
    }

    /// The current occupant's phase, or `None` for any stale token. Stale
    /// references never name the successor.
    pub(crate) fn phase_of(&self, token: LoaderToken) -> Option<SlotPhase> {
        match &self.slots[usize::from(token.slot())] {
            Slot::Live(context) if context.token == token => Some(context.phase),
            _ => None,
        }
    }

    /// Whether the fixed prefix has been observed drained. Poll progress
    /// only; the acknowledgement re-proves the consumer position itself.
    pub(crate) fn prefix_complete(&self, token: LoaderToken) -> Option<bool> {
        match &self.slots[usize::from(token.slot())] {
            Slot::Live(context) if context.token == token => Some(context.prefix_complete),
            _ => None,
        }
    }

    fn check_domain(&self, domain: LifetimeDomain) -> Result<(), LifetimeError> {
        if domain == self.domain {
            Ok(())
        } else {
            Err(LifetimeError::ForeignDomain)
        }
    }

    fn live(&self, token: LoaderToken) -> Result<&LiveSlot, LifetimeError> {
        match &self.slots[usize::from(token.slot())] {
            Slot::Live(context) if context.token == token => Ok(context),
            _ => Err(LifetimeError::StaleToken),
        }
    }

    fn live_mut(&mut self, token: LoaderToken) -> Result<&mut LiveSlot, LifetimeError> {
        match &mut self.slots[usize::from(token.slot())] {
            Slot::Live(context) if context.token == token => Ok(context),
            _ => Err(LifetimeError::StaleToken),
        }
    }

    fn burnable_slot(&self) -> Option<(u8, u32)> {
        for (index, slot) in self.slots.iter().enumerate() {
            let generation = match slot {
                Slot::Free { generation } | Slot::Reclaimable { generation } => *generation,
                Slot::Live(_) | Slot::Withheld { .. } => continue,
            };
            if generation < u32::MAX {
                return Some((index as u8, generation));
            }
        }
        None
    }

    /// Reserve storage and burn one generation. Failed publication/attach
    /// burns through [`Self::prepare_new_faulted`]; nothing rolls back.
    pub(crate) fn prepare_new(
        &mut self,
        domain: LifetimeDomain,
    ) -> Result<LoaderToken, LifetimeError> {
        self.check_domain(domain)?;
        if self.charged_contexts() == MAX_LIFETIME_SLOTS {
            return Err(LifetimeError::CapacityExhausted);
        }
        let Some((slot, burned)) = self.burnable_slot() else {
            return Err(LifetimeError::GenerationExhausted);
        };
        let generation = burned + 1;
        let token = LoaderToken::new(generation, slot).expect("burned generation is nonzero");
        self.slots[usize::from(slot)] = Slot::Live(Box::new(LiveSlot::new(token)));
        Ok(token)
    }

    /// Model a failed publication/attach: the generation burns, the slot
    /// stays free, and at most one pending descriptor charge is retained
    /// until [`Self::cleanup_pending`]. A full descriptor budget refuses the
    /// charge but the burn still sticks.
    pub(crate) fn prepare_new_faulted(
        &mut self,
        domain: LifetimeDomain,
    ) -> Result<LoaderToken, LifetimeError> {
        self.check_domain(domain)?;
        if self.charged_contexts() == MAX_LIFETIME_SLOTS {
            return Err(LifetimeError::CapacityExhausted);
        }
        let Some((slot, burned)) = self.burnable_slot() else {
            return Err(LifetimeError::GenerationExhausted);
        };
        let generation = burned + 1;
        self.slots[usize::from(slot)] = Slot::Free { generation };
        if self.charged_descriptors() < self.max_descriptors() {
            self.pending_charges
                .push(PendingCharge { slot, generation });
        } else {
            return Err(LifetimeError::DescriptorExhausted);
        }
        Err(LifetimeError::InjectedPrepareFault { slot, generation })
    }

    pub(crate) fn cleanup_pending(
        &mut self,
        domain: LifetimeDomain,
        slot: u8,
        generation: u32,
    ) -> Result<(), LifetimeError> {
        self.check_domain(domain)?;
        let position = self
            .pending_charges
            .iter()
            .position(|charge| charge.slot == slot && charge.generation == generation)
            .ok_or(LifetimeError::PendingMismatch)?;
        self.pending_charges.remove(position);
        Ok(())
    }

    pub(crate) fn activate(
        &mut self,
        domain: LifetimeDomain,
        token: LoaderToken,
    ) -> Result<(), LifetimeError> {
        self.check_domain(domain)?;
        let context = self.live_mut(token)?;
        if context.phase != SlotPhase::Prepared {
            return Err(LifetimeError::UnexpectedPhase {
                expected: "Prepared",
                actual: context.phase,
            });
        }
        context.phase = SlotPhase::Active;
        Ok(())
    }

    /// Cancel a prepared-but-never-attached context only after its producer,
    /// queued-work and scan custody settles. Staged binding metadata may be
    /// discarded; the burned generation never rolls back.
    pub(crate) fn cancel_prepared(
        &mut self,
        domain: LifetimeDomain,
        token: LoaderToken,
    ) -> Result<(), LifetimeError> {
        self.check_domain(domain)?;
        let slot = token.slot();
        let context = self.live_mut(token)?;
        if context.phase != SlotPhase::Prepared {
            return Err(LifetimeError::UnexpectedPhase {
                expected: "Prepared",
                actual: context.phase,
            });
        }
        if context.short_refs != 0 || context.long_refs != 0 {
            return Err(LifetimeError::ProducersActive {
                short: context.short_refs,
                long: context.long_refs,
            });
        }
        for queue in QueueKind::ALL {
            let count = context.queued[queue.index()];
            if count != 0 {
                return Err(LifetimeError::RecordsPending { queue, count });
            }
        }
        if context.pending_scans != 0 {
            return Err(LifetimeError::ScansPending(context.pending_scans));
        }
        let generation = context.token.generation();
        self.slots[usize::from(slot)] = Slot::Free { generation };
        Ok(())
    }

    /// Short callback admission. Open only before retirement closes the
    /// gate; L2 implements the checked CAS behind this rule.
    pub(crate) fn acquire_short(
        &mut self,
        domain: LifetimeDomain,
        token: LoaderToken,
    ) -> Result<(), LifetimeError> {
        self.check_domain(domain)?;
        let context = self.live_mut(token)?;
        match context.phase {
            SlotPhase::Prepared | SlotPhase::Active => {}
            SlotPhase::Quarantined => return Err(LifetimeError::Quarantined),
            _ => return Err(LifetimeError::AdmissionClosed),
        }
        context.short_refs = context.short_refs.checked_add(1).ok_or_else(|| {
            context.phase = SlotPhase::Quarantined;
            LifetimeError::BookkeepingOverflow
        })?;
        Ok(())
    }

    pub(crate) fn release_short(
        &mut self,
        domain: LifetimeDomain,
        token: LoaderToken,
    ) -> Result<(), LifetimeError> {
        self.check_domain(domain)?;
        let context = self.live_mut(token)?;
        context.short_refs = context
            .short_refs
            .checked_sub(1)
            .ok_or(LifetimeError::UnbalancedRelease)?;
        Ok(())
    }

    /// Discovery-state insertion takes one long lease while the entry body
    /// still holds its short guard. New producer leases stop once the
    /// context is proven quiet.
    pub(crate) fn insert_state(
        &mut self,
        domain: LifetimeDomain,
        token: LoaderToken,
    ) -> Result<(), LifetimeError> {
        self.check_domain(domain)?;
        let context = self.live_mut(token)?;
        match context.phase {
            SlotPhase::Prepared | SlotPhase::Active | SlotPhase::Closing => {}
            SlotPhase::Quarantined => return Err(LifetimeError::Quarantined),
            _ => return Err(LifetimeError::AdmissionClosed),
        }
        if context.short_refs == 0 {
            return Err(LifetimeError::MissingShortGuard);
        }
        context.long_refs = context.long_refs.checked_add(1).ok_or_else(|| {
            context.phase = SlotPhase::Quarantined;
            LifetimeError::BookkeepingOverflow
        })?;
        Ok(())
    }

    /// Native guarded removal. Success refunds the long lease; failure
    /// poisons and pins the context without refunding it.
    pub(crate) fn remove_state(
        &mut self,
        domain: LifetimeDomain,
        token: LoaderToken,
        deleted: bool,
    ) -> Result<(), LifetimeError> {
        self.check_domain(domain)?;
        let context = self.live_mut(token)?;
        if context.long_refs == 0 {
            return Err(LifetimeError::UnbalancedRelease);
        }
        if !deleted {
            context.phase = SlotPhase::Quarantined;
            return Err(LifetimeError::StateDeleteFailed);
        }
        context.long_refs -= 1;
        Ok(())
    }
}

/// Loader attach cookie: exactly the token. L2's BPF resolves it through
/// the token-keyed gate; old-format cookies never issue after the atomic
/// cutover and fail closed at lookup.
pub(crate) fn loader_attach_cookie(token: LoaderToken) -> u64 {
    token.bits()
}

pub(crate) fn decode_loader_cookie(cookie: u64) -> Option<LoaderToken> {
    LoaderToken::from_bits(cookie)
}

/// Dynamic export cookie: `(token << 24) | site_ordinal`. The 40-bit token
/// plus 24-bit ordinal fill exactly 64 bits.
pub(crate) fn export_cookie(token: LoaderToken, ordinal: u32) -> Option<u64> {
    if ordinal == 0 || ordinal > MAX_SITE_ORDINAL {
        return None;
    }
    Some((token.bits() << 24) | u64::from(ordinal))
}

pub(crate) fn decode_export_cookie(cookie: u64) -> Option<(LoaderToken, u32)> {
    let ordinal = (cookie & 0x00ff_ffff) as u32;
    if ordinal == 0 {
        return None;
    }
    Some((LoaderToken::from_bits(cookie >> 24)?, ordinal))
}

#[cfg(test)]
mod tests;
