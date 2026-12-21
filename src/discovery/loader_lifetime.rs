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
//! [`super::loader::LoaderRegistry`]'s 256-context refusal path until L2/L3
//! land atomically. L2 binds the real BPF producer guards, maps and wire
//! transport to the cookie contract pinned here; L3 wires Engine queue/scan
//! accounting and link cleanup into the fence acknowledgement. Queued-work
//! references are split by the five owning queues so L3's wiring checklist
//! is explicit; export bindings carry the real (view, object, offset, hook,
//! ABI) tuple, and L2 seals its BPF/wire transport.

use std::sync::atomic::{AtomicU64, Ordering};

use p11scope_manifest::elf::{ElfAbi, SymbolFact};

use super::identity::PinnedObjectId;
use crate::process::ProcessViewId;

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

/// Typed model refusal. Messages carry counts, never private token bits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LifetimeError {
    ForeignDomain,
    StaleToken,
    CapacityExhausted,
    GenerationExhausted,
    GenerationRollback,
    SiteExhausted,
    DescriptorExhausted,
    AdmissionClosed,
    UnexpectedPhase {
        expected: &'static str,
        actual: SlotPhase,
    },
    ProducersActive {
        short: u64,
        long: u64,
    },
    QAlreadyFixed,
    DrainIncomplete {
        consumer: u64,
        fence_q: u64,
    },
    ForeignBusyBeforeQ,
    RecordsPending {
        queue: QueueKind,
        count: u64,
    },
    ScansPending(u64),
    DescriptorsPending(usize),
    CleanupIncomplete,
    CleanupFailed,
    Quarantined,
    PermanentQuarantine,
    BookkeepingOverflow,
    UnbalancedRelease,
    MissingShortGuard,
    StateDeleteFailed,
    LinksStillOpen,
    UnknownDescriptor,
    ExportAlreadyClosed,
    PendingMismatch,
    InvalidCeiling,
    InjectedPrepareFault {
        slot: u8,
        generation: u32,
    },
}

impl std::fmt::Display for LifetimeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ForeignDomain => write!(formatter, "foreign domain cannot use this registry"),
            Self::StaleToken => write!(formatter, "token is not the current occupant"),
            Self::CapacityExhausted => write!(formatter, "256 loader contexts are charged"),
            Self::GenerationExhausted => write!(formatter, "no slot has a burnable generation"),
            Self::GenerationRollback => write!(formatter, "generations never roll back"),
            Self::SiteExhausted => write!(formatter, "site ordinals are exhausted"),
            Self::DescriptorExhausted => write!(formatter, "descriptor budget is exhausted"),
            Self::AdmissionClosed => write!(formatter, "retiring context admits no new work"),
            Self::UnexpectedPhase { expected, actual } => {
                write!(formatter, "expected {expected}, found {actual:?}")
            }
            Self::ProducersActive { short, long } => write!(
                formatter,
                "producers are not quiet: {short} short and {long} long references"
            ),
            Self::QAlreadyFixed => write!(formatter, "the fence position is already fixed"),
            Self::DrainIncomplete { consumer, fence_q } => write!(
                formatter,
                "consumer {consumer} has not reached fence {fence_q}"
            ),
            Self::ForeignBusyBeforeQ => {
                write!(formatter, "a foreign BUSY record blocks the prefix")
            }
            Self::RecordsPending { queue, count } => {
                write!(formatter, "{count} {queue:?} records await disposition")
            }
            Self::ScansPending(count) => write!(formatter, "{count} scans await settlement"),
            Self::DescriptorsPending(count) => {
                write!(formatter, "{count} descriptors await settlement")
            }
            Self::CleanupIncomplete => write!(formatter, "link cleanup is not recorded"),
            Self::CleanupFailed => write!(formatter, "link cleanup failed; custody is retained"),
            Self::Quarantined => write!(formatter, "the context is quarantined"),
            Self::PermanentQuarantine => {
                write!(formatter, "quarantined contexts never retire")
            }
            Self::BookkeepingOverflow => write!(formatter, "reference count would wrap"),
            Self::UnbalancedRelease => write!(formatter, "release exceeds held references"),
            Self::MissingShortGuard => write!(formatter, "insertion needs a held short guard"),
            Self::StateDeleteFailed => {
                write!(formatter, "state deletion failed; the lease is pinned")
            }
            Self::LinksStillOpen => write!(formatter, "links close before settlement"),
            Self::UnknownDescriptor => write!(formatter, "no such export descriptor"),
            Self::ExportAlreadyClosed => write!(formatter, "export links are already closed"),
            Self::PendingMismatch => write!(formatter, "no matching pending charge"),
            Self::InvalidCeiling => write!(formatter, "descriptor ceiling is not finite"),
            Self::InjectedPrepareFault { slot, generation } => write!(
                formatter,
                "injected prepare fault burned slot {slot} generation {generation}"
            ),
        }
    }
}

impl std::error::Error for LifetimeError {}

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
    /// permanent quarantine. Free and reclaimable storage is uncharged.
    pub(crate) fn charged_contexts(&self) -> usize {
        self.slots
            .iter()
            .filter(|slot| matches!(slot, Slot::Live(_)))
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
                Slot::Live(_) => continue,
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

    /// Charge one queued reference on collection. Consumer-side: allowed in
    /// every live phase so retiring contexts keep exact custody.
    pub(crate) fn collect_record(
        &mut self,
        domain: LifetimeDomain,
        token: LoaderToken,
        queue: QueueKind,
    ) -> Result<(), LifetimeError> {
        self.check_domain(domain)?;
        let context = self.live_mut(token)?;
        match context.queued[queue.index()].checked_add(1) {
            Some(next) => context.queued[queue.index()] = next,
            None => {
                context.phase = SlotPhase::Quarantined;
                return Err(LifetimeError::BookkeepingOverflow);
            }
        }
        Ok(())
    }

    pub(crate) fn dispose_record(
        &mut self,
        domain: LifetimeDomain,
        token: LoaderToken,
        queue: QueueKind,
    ) -> Result<(), LifetimeError> {
        self.check_domain(domain)?;
        let context = self.live_mut(token)?;
        let cell = &mut context.queued[queue.index()];
        *cell = cell
            .checked_sub(1)
            .ok_or(LifetimeError::UnbalancedRelease)?;
        Ok(())
    }

    pub(crate) fn register_scan(
        &mut self,
        domain: LifetimeDomain,
        token: LoaderToken,
    ) -> Result<(), LifetimeError> {
        self.check_domain(domain)?;
        let context = self.live_mut(token)?;
        context.pending_scans = context.pending_scans.checked_add(1).ok_or_else(|| {
            context.phase = SlotPhase::Quarantined;
            LifetimeError::BookkeepingOverflow
        })?;
        Ok(())
    }

    pub(crate) fn settle_scan(
        &mut self,
        domain: LifetimeDomain,
        token: LoaderToken,
    ) -> Result<(), LifetimeError> {
        self.check_domain(domain)?;
        let context = self.live_mut(token)?;
        context.pending_scans = context
            .pending_scans
            .checked_sub(1)
            .ok_or(LifetimeError::UnbalancedRelease)?;
        Ok(())
    }

    /// One publication-surface arm (FunctionList, InterfaceList or
    /// Interface selection). Recorded while the context can still publish.
    pub(crate) fn record_publication(
        &mut self,
        domain: LifetimeDomain,
        token: LoaderToken,
    ) -> Result<(), LifetimeError> {
        self.check_domain(domain)?;
        let context = self.live_mut(token)?;
        match context.phase {
            SlotPhase::Prepared | SlotPhase::Active => {}
            SlotPhase::Quarantined => return Err(LifetimeError::Quarantined),
            _ => {
                return Err(LifetimeError::UnexpectedPhase {
                    expected: "Prepared or Active",
                    actual: context.phase,
                });
            }
        }
        context.publication_arms = context.publication_arms.saturating_add(1);
        Ok(())
    }

    /// One useful controlled call. Calls execute only while attached.
    pub(crate) fn record_call(
        &mut self,
        domain: LifetimeDomain,
        token: LoaderToken,
    ) -> Result<(), LifetimeError> {
        self.check_domain(domain)?;
        let context = self.live_mut(token)?;
        if context.phase != SlotPhase::Active {
            return Err(LifetimeError::UnexpectedPhase {
                expected: "Active",
                actual: context.phase,
            });
        }
        context.useful_calls = context.useful_calls.saturating_add(1);
        Ok(())
    }

    /// Bind one export site. The same context/binding retry reuses the
    /// exact descriptor; a distinct binding mints the next checked ordinal
    /// and charges one descriptor. New binds stop when admission closes.
    pub(crate) fn bind_export(
        &mut self,
        domain: LifetimeDomain,
        token: LoaderToken,
        binding: ExportBinding,
    ) -> Result<u64, LifetimeError> {
        self.check_domain(domain)?;
        let retry = {
            let context = self.live(token)?;
            match context.phase {
                SlotPhase::Prepared | SlotPhase::Active => {}
                SlotPhase::Quarantined => return Err(LifetimeError::Quarantined),
                _ => return Err(LifetimeError::AdmissionClosed),
            }
            context
                .descriptors
                .iter()
                .find(|known| known.binding == binding)
                .map(|known| known.cookie)
        };
        if let Some(cookie) = retry {
            return Ok(cookie);
        }
        if self.charged_descriptors() >= self.max_descriptors() {
            return Err(LifetimeError::DescriptorExhausted);
        }
        let context = self.live_mut(token)?;
        let ordinal = context
            .site_high_water
            .checked_add(1)
            .filter(|next| *next <= MAX_SITE_ORDINAL)
            .ok_or(LifetimeError::SiteExhausted)?;
        let cookie = export_cookie(token, ordinal).expect("checked ordinal fits the cookie");
        context.site_high_water = ordinal;
        context.descriptors.push(LiveDescriptor {
            cookie,
            binding,
            links_closed: false,
        });
        Ok(cookie)
    }

    /// Close an export's links. The charge stays until deferred dispatch
    /// settles through [`Self::settle_export`].
    pub(crate) fn release_export(
        &mut self,
        domain: LifetimeDomain,
        token: LoaderToken,
        cookie: u64,
    ) -> Result<(), LifetimeError> {
        self.check_domain(domain)?;
        let context = self.live_mut(token)?;
        let descriptor = context
            .descriptors
            .iter_mut()
            .find(|known| known.cookie == cookie)
            .ok_or(LifetimeError::UnknownDescriptor)?;
        if descriptor.links_closed {
            return Err(LifetimeError::ExportAlreadyClosed);
        }
        descriptor.links_closed = true;
        Ok(())
    }

    /// Settle one export after its deferred dispatch completes. Links close
    /// first; settlement frees the charge.
    pub(crate) fn settle_export(
        &mut self,
        domain: LifetimeDomain,
        token: LoaderToken,
        cookie: u64,
    ) -> Result<(), LifetimeError> {
        self.check_domain(domain)?;
        let context = self.live_mut(token)?;
        let position = context
            .descriptors
            .iter()
            .position(|known| known.cookie == cookie)
            .ok_or(LifetimeError::UnknownDescriptor)?;
        if !context.descriptors[position].links_closed {
            return Err(LifetimeError::LinksStillOpen);
        }
        context.descriptors.remove(position);
        Ok(())
    }

    /// Close new entry admission for the exact token and return the owned
    /// retirement cursor. Return consumers stay attached; accepted work
    /// settles through the normal path.
    pub(crate) fn begin_retirement(
        &mut self,
        domain: LifetimeDomain,
        token: LoaderToken,
    ) -> Result<LoaderRetirement, LifetimeError> {
        self.check_domain(domain)?;
        let context = self.live_mut(token)?;
        match context.phase {
            SlotPhase::Active => {}
            SlotPhase::Quarantined => return Err(LifetimeError::PermanentQuarantine),
            _ => {
                return Err(LifetimeError::UnexpectedPhase {
                    expected: "Active",
                    actual: context.phase,
                });
            }
        }
        context.phase = SlotPhase::Closing;
        Ok(LoaderRetirement { domain, token })
    }

    /// Observe closed-and-zero: every accepted body and discovery-state
    /// lease has finished. Anything still held is honest Pending-equivalent
    /// evidence, never authority to proceed.
    pub(crate) fn observe_closed_zero(
        &mut self,
        retirement: &LoaderRetirement,
    ) -> Result<(), LifetimeError> {
        self.check_domain(retirement.domain)?;
        let context = self.live_mut(retirement.token)?;
        if context.phase != SlotPhase::Closing {
            return Err(LifetimeError::UnexpectedPhase {
                expected: "Closing",
                actual: context.phase,
            });
        }
        if context.short_refs != 0 || context.long_refs != 0 {
            return Err(LifetimeError::ProducersActive {
                short: context.short_refs,
                long: context.long_refs,
            });
        }
        context.phase = SlotPhase::ProducersQuiet;
        Ok(())
    }

    /// Sample the retained ring's exact producer position after the local
    /// proof. The fence is fixed once; a later snapshot never replaces it.
    pub(crate) fn sample_q(
        &mut self,
        retirement: &LoaderRetirement,
        fence_q: u64,
    ) -> Result<(), LifetimeError> {
        self.check_domain(retirement.domain)?;
        let context = self.live_mut(retirement.token)?;
        if context.fence_q.is_some() {
            return Err(LifetimeError::QAlreadyFixed);
        }
        if context.phase != SlotPhase::ProducersQuiet {
            return Err(LifetimeError::UnexpectedPhase {
                expected: "ProducersQuiet",
                actual: context.phase,
            });
        }
        context.fence_q = Some(fence_q);
        context.phase = SlotPhase::Draining;
        Ok(())
    }

    /// Drain the fixed prefix with the single consumer. Records beyond Q
    /// are ordinary continuing traffic; an already-advanced shared consumer
    /// completes the prefix and waits only for queued disposition.
    pub(crate) fn drain_prefix(
        &mut self,
        retirement: &LoaderRetirement,
        drain: ConsumerDrain,
    ) -> Result<PrefixOutcome, LifetimeError> {
        self.check_domain(retirement.domain)?;
        let context = self.live_mut(retirement.token)?;
        if context.phase != SlotPhase::Draining {
            return Err(LifetimeError::UnexpectedPhase {
                expected: "Draining",
                actual: context.phase,
            });
        }
        let fence_q = context.fence_q.expect("draining implies a fixed fence");
        if drain.consumer < fence_q {
            if drain.busy_before_q {
                return Ok(PrefixOutcome::Pending(PendingReason::ForeignBusy));
            }
            return Ok(PrefixOutcome::Pending(PendingReason::Draining));
        }
        context.prefix_complete = true;
        Ok(PrefixOutcome::PrefixComplete)
    }

    /// Mint the typed fence after close, closed-zero and Q sampling. Queue
    /// and scan disposition are the acknowledgement's business, not the
    /// mint's.
    pub(crate) fn mint_fence(
        &mut self,
        retirement: &LoaderRetirement,
    ) -> Result<LoaderRetirementFence, LifetimeError> {
        self.check_domain(retirement.domain)?;
        let context = self.live(retirement.token)?;
        if context.phase != SlotPhase::Draining {
            return Err(LifetimeError::UnexpectedPhase {
                expected: "Draining",
                actual: context.phase,
            });
        }
        Ok(LoaderRetirementFence {
            domain: retirement.domain,
            token: retirement.token,
            fence_q: context.fence_q.expect("draining implies a fixed fence"),
        })
    }

    /// Record return-link/config cleanup. Failure retains custody; a later
    /// success may still complete the retirement.
    pub(crate) fn record_link_cleanup(
        &mut self,
        domain: LifetimeDomain,
        token: LoaderToken,
        success: bool,
    ) -> Result<(), LifetimeError> {
        self.check_domain(domain)?;
        let context = self.live_mut(token)?;
        if context.phase != SlotPhase::Draining {
            return Err(LifetimeError::UnexpectedPhase {
                expected: "Draining",
                actual: context.phase,
            });
        }
        context.cleanup = Some(success);
        Ok(())
    }

    /// Settled pre-check for the Finish path: validate the fence domain
    /// first (like every registry entry point), then report the fence's
    /// own token when its slot already sits reclaimable for that
    /// generation. Anything else returns `None` and the caller runs the
    /// full acknowledgement, which keeps custody on every refusal. The
    /// fence position needs no comparison here: it is fixed once per
    /// retirement, and post-reclaim currency comes from the slot state.
    pub(crate) fn fence_settled(
        &self,
        fence: &LoaderRetirementFence,
    ) -> Result<Option<LoaderToken>, LifetimeError> {
        self.check_domain(fence.domain)?;
        match &self.slots[usize::from(fence.token.slot())] {
            Slot::Reclaimable { generation } if *generation == fence.token.generation() => {
                Ok(Some(fence.token))
            }
            _ => Ok(None),
        }
    }

    /// Acknowledge a same-domain fence after the fixed prefix drained, every
    /// queued reference and scan reached disposition, every descriptor
    /// settled and link cleanup succeeded. Success preserves the immutable
    /// historical fact and frees storage; anything else refuses with the
    /// exact outstanding custody. The fence is a borrowable receipt: retry
    /// is safe, and a second acknowledgement after reclamation finds a
    /// stale token, never the successor.
    pub(crate) fn ack_fence(
        &mut self,
        fence: &LoaderRetirementFence,
        drain: ConsumerDrain,
    ) -> Result<ReclaimedSlot, LifetimeError> {
        self.check_domain(fence.domain)?;
        let slot = fence.token.slot();
        let context = self.live(fence.token)?;
        if context.token != fence.token || context.fence_q != Some(fence.fence_q) {
            return Err(LifetimeError::StaleToken);
        }
        if context.phase != SlotPhase::Draining {
            return Err(LifetimeError::UnexpectedPhase {
                expected: "Draining",
                actual: context.phase,
            });
        }
        match context.cleanup {
            Some(true) => {}
            Some(false) => return Err(LifetimeError::CleanupFailed),
            None => return Err(LifetimeError::CleanupIncomplete),
        }
        if drain.consumer < fence.fence_q {
            if drain.busy_before_q {
                return Err(LifetimeError::ForeignBusyBeforeQ);
            }
            return Err(LifetimeError::DrainIncomplete {
                consumer: drain.consumer,
                fence_q: fence.fence_q,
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
        if !context.descriptors.is_empty() {
            return Err(LifetimeError::DescriptorsPending(context.descriptors.len()));
        }
        let fact = HistoricalFact {
            token: context.token,
            publication_arms: context.publication_arms,
            useful_calls: context.useful_calls,
        };
        let generation = context.token.generation();
        self.history.push(fact);
        self.slots[usize::from(slot)] = Slot::Reclaimable { generation };
        Ok(ReclaimedSlot {
            slot,
            retired_generation: generation,
        })
    }

    /// L1 model-test seams. Each obeys the same domain/currency/phase rules
    /// it helps test; production drivers never call them. They stand in for
    /// states reachable only after billions of incarnations (exhaustion) or
    /// under native fault injection (counter overflow).
    pub(crate) fn inject_slot_generation(
        &mut self,
        domain: LifetimeDomain,
        slot: u8,
        generation: u32,
    ) -> Result<(), LifetimeError> {
        self.check_domain(domain)?;
        match &mut self.slots[usize::from(slot)] {
            Slot::Free {
                generation: current,
            }
            | Slot::Reclaimable {
                generation: current,
            } => {
                if generation < *current {
                    return Err(LifetimeError::GenerationRollback);
                }
                *current = generation;
                Ok(())
            }
            Slot::Live(_) => Err(LifetimeError::StaleToken),
        }
    }

    pub(crate) fn inject_site_high_water(
        &mut self,
        domain: LifetimeDomain,
        token: LoaderToken,
        high_water: u32,
    ) -> Result<(), LifetimeError> {
        self.check_domain(domain)?;
        let context = self.live_mut(token)?;
        if high_water < context.site_high_water {
            return Err(LifetimeError::GenerationRollback);
        }
        context.site_high_water = high_water;
        Ok(())
    }

    pub(crate) fn inject_refs(
        &mut self,
        domain: LifetimeDomain,
        token: LoaderToken,
        short: u64,
        long: u64,
        queued: u64,
    ) -> Result<(), LifetimeError> {
        self.check_domain(domain)?;
        let context = self.live_mut(token)?;
        context.short_refs = short;
        context.long_refs = long;
        context.queued = [queued; 5];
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
