//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/native_retirement.rs

use super::*;

pub(super) fn add_bytes(bytes: &mut usize, extra: usize) -> Result<()> {
    *bytes = bytes
        .checked_add(extra)
        .ok_or_else(|| anyhow::anyhow!("collected retirement backing overflow"))?;
    Ok(())
}

pub(super) fn array_bytes<T>(capacity: usize) -> Result<usize> {
    capacity
        .checked_mul(std::mem::size_of::<T>())
        .filter(|bytes| *bytes <= isize::MAX as usize)
        .and_then(|bytes| {
            bytes.checked_add(if capacity == 0 {
                0
            } else {
                OWNED_ALLOCATION_PADDING
            })
        })
        .ok_or_else(|| anyhow::anyhow!("collected retirement capacity overflow"))
}

#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SlotSizing {
    pub(super) base: bool,
    pub(super) name: usize,
}

impl SlotSizing {
    // One field group or one owned name. Never clone/sort an input descriptor.
    pub(super) fn step(&mut self, slot: &Slot, bytes: &mut usize) -> Result<bool> {
        if !self.base {
            add_bytes(bytes, slot.object_path.capacity())?;
            add_bytes(bytes, OWNED_ALLOCATION_PADDING)?;
            add_bytes(bytes, array_bytes::<String>(slot.names.capacity())?)?;
            add_bytes(bytes, array_bytes_for(&slot.module_ids)?)?;
            self.base = true;
        } else if let Some(name) = slot.names.get(self.name) {
            add_bytes(bytes, name.capacity())?;
            add_bytes(bytes, OWNED_ALLOCATION_PADDING)?;
            self.name += 1;
        } else {
            return Ok(true);
        }
        Ok(false)
    }
}

pub(super) fn array_bytes_for<T>(values: &Vec<T>) -> Result<usize> {
    array_bytes::<T>(values.capacity())
}

/// Engine-side measure of removed-input bytes, using the same per-slot
/// sizing as the native preflight. The Engine measures each source slot,
/// whose capacities cover the exact clone it builds, so the lease always
/// covers the preflight sum.
pub(crate) struct RetainedInputMeasure {
    pub(super) bytes: usize,
    pub(super) sizing: SlotSizing,
}

impl RetainedInputMeasure {
    pub(crate) fn new(removed: usize) -> Result<Self> {
        let mut bytes = std::mem::size_of::<RetainedRetirementInput>();
        add_bytes(&mut bytes, array_bytes::<Slot>(removed)?)?;
        Ok(Self {
            bytes,
            sizing: SlotSizing::default(),
        })
    }

    pub(crate) fn step(&mut self, source: &Slot) -> Result<bool> {
        if self.sizing.step(source, &mut self.bytes)? {
            self.sizing = SlotSizing::default();
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }
}

// Refusal-only cache/version checks beneath the actual Session/Q owner and
// exclusive mutation fence. Inline BTreeMap/PairBook addresses are not owner
// identity: moving the same Session must not replace its native ownership.
#[derive(Clone, Copy)]
pub(super) struct RegistryFence {
    pub(super) links: usize,
    pub(super) link_count: usize,
    pub(super) target_count: usize,
    pub(super) pair_state: (u64, u64, usize, bool),
}

impl RegistryFence {
    pub(super) fn new(
        links: &[RegisteredLink],
        retained: &BTreeMap<u32, RetainedStaticTarget>,
        pairs: &PairBook,
    ) -> Self {
        Self {
            links: links.as_ptr() as usize,
            link_count: links.len(),
            target_count: retained.len(),
            pair_state: pairs.collected_fence(),
        }
    }
    pub(super) fn matches(
        &self,
        links: &[RegisteredLink],
        retained: &BTreeMap<u32, RetainedStaticTarget>,
        pairs: &PairBook,
    ) -> bool {
        self.links == links.as_ptr() as usize
            && self.link_count == links.len()
            && self.target_count == retained.len()
            && self.pair_state == pairs.collected_fence()
    }
}

pub(super) struct CollectedPreflight {
    pub(super) input: NonZeroU64,
    // Address is a refusal-only cache fence. Every call must additionally
    // validate the borrowed original Q, its real domains and ring bounds.
    pub(super) q: usize,
    pub(super) scope: UProbeScope,
    pub(super) fence: RegistryFence,
    pub(super) worker: CleanupWorkerIdentity,
    pub(super) phase: PreflightPhase,
    pub(super) sizing: SlotSizing,
    pub(super) bytes: usize,
    pub(super) backing: usize,
    pub(super) high: usize,
    pub(super) ranks: [usize; 10],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PreflightPhase {
    InputBase,
    Input(usize),
    InputCovered,
    Registry(usize),
    Targets {
        after: Option<u32>,
        current: Option<u32>,
    },
    Stamps {
        after: Option<u32>,
        current: Option<u32>,
    },
    Admit,
}

pub(super) type PreflightCheckpoint =
    (PreflightPhase, SlotSizing, usize, usize, usize, [usize; 10]);

impl CollectedPreflight {
    pub(super) fn checkpoint(&self) -> PreflightCheckpoint {
        (
            self.phase,
            self.sizing,
            self.bytes,
            self.backing,
            self.high,
            self.ranks,
        )
    }

    pub(super) fn step(
        &mut self,
        input: &RetainedRetirementInput,
        reserver: &SemanticResourceReserver,
        links: &[RegisteredLink],
        retained: &BTreeMap<u32, RetainedStaticTarget>,
        pairs: &PairBook,
    ) -> Result<bool> {
        let checkpoint = self.checkpoint();
        let result = self.step_inner(input, reserver, links, retained, pairs);
        if result.is_err() {
            (
                self.phase,
                self.sizing,
                self.bytes,
                self.backing,
                self.high,
                self.ranks,
            ) = checkpoint;
        }
        result
    }

    pub(super) fn step_inner(
        &mut self,
        input: &RetainedRetirementInput,
        reserver: &SemanticResourceReserver,
        links: &[RegisteredLink],
        retained: &BTreeMap<u32, RetainedStaticTarget>,
        pairs: &PairBook,
    ) -> Result<bool> {
        match &mut self.phase {
            PreflightPhase::InputBase => {
                anyhow::ensure!(
                    !input.removed.is_empty() && input.removed.len() <= retained.len(),
                    "collected retirement needs a bounded nonempty original selection"
                );
                self.bytes = std::mem::size_of::<RetainedRetirementInput>();
                add_bytes(&mut self.bytes, array_bytes_for(&input.removed)?)?;
                self.phase = PreflightPhase::Input(0);
            }
            PreflightPhase::Input(index) => {
                if let Some(slot) = input.removed.get(*index) {
                    if !self.sizing.base {
                        anyhow::ensure!(
                            retained.contains_key(&slot.index),
                            "collected retirement index has no original retained owner"
                        );
                        self.high = self.high.max(
                            (slot.index as usize)
                                .checked_add(1)
                                .ok_or_else(|| anyhow::anyhow!("original slot bound overflow"))?,
                        );
                    }
                    if self.sizing.step(slot, &mut self.bytes)? {
                        self.sizing = SlotSizing::default();
                        *index += 1;
                    }
                } else {
                    self.phase = PreflightPhase::InputCovered;
                }
            }
            PreflightPhase::InputCovered => {
                anyhow::ensure!(
                    reserver.covers(&input.storage, self.bytes),
                    "collected retirement input is foreign or undercharged"
                );
                self.phase = PreflightPhase::Registry(0);
            }
            PreflightPhase::Registry(index) => {
                if let Some(link) = links.get(*index) {
                    let rank = DetachOrder.rank(&link.producer()) as usize;
                    self.ranks[rank] = self.ranks[rank]
                        .checked_add(1)
                        .ok_or_else(|| anyhow::anyhow!("collected retirement rank overflow"))?;
                    if let RegisteredLink::MultiUProbe { slots, fds, .. } = link {
                        add_bytes(&mut self.backing, array_bytes_for(slots)?)?;
                        add_bytes(&mut self.backing, array_bytes_for(fds)?)?;
                    }
                    *index += 1;
                } else {
                    self.phase = PreflightPhase::Targets {
                        after: None,
                        current: None,
                    };
                }
            }
            PreflightPhase::Targets { after, current } => {
                if let Some(index) = *current {
                    let target = retained
                        .get(&index)
                        .ok_or_else(|| anyhow::anyhow!("original target vanished"))?;
                    if self.sizing.step(&target.slot, &mut self.backing)? {
                        self.sizing = SlotSizing::default();
                        *after = Some(index);
                        *current = None;
                    }
                } else if let Some((index, target)) = next_target(retained, *after) {
                    add_bytes(&mut self.backing, target.path.capacity())?;
                    add_bytes(&mut self.backing, OWNED_ALLOCATION_PADDING)?;
                    if let Some(held) = &target.held {
                        add_bytes(
                            &mut self.backing,
                            held.retained_copy_allocation_charge()
                                .ok_or_else(|| anyhow::anyhow!("held target backing overflow"))?,
                        )?;
                    }
                    *current = Some(index);
                } else {
                    self.phase = PreflightPhase::Stamps {
                        after: None,
                        current: None,
                    };
                }
            }
            PreflightPhase::Stamps { after, current } => {
                if let Some(index) = *current {
                    let (_, stamp) = pairs
                        .next_collected_stamp(index.checked_sub(1))
                        .filter(|(actual, _)| *actual == index)
                        .ok_or_else(|| anyhow::anyhow!("original pair stamp vanished"))?;
                    if self.sizing.step(&stamp.slot, &mut self.backing)? {
                        self.sizing = SlotSizing::default();
                        *after = Some(index);
                        *current = None;
                    }
                } else if let Some((index, stamp)) = pairs.next_collected_stamp(*after) {
                    add_bytes(
                        &mut self.backing,
                        stamp
                            .target
                            .retained_copy_allocation_charge()
                            .ok_or_else(|| anyhow::anyhow!("pair target backing overflow"))?,
                    )?;
                    *current = Some(index);
                } else {
                    self.phase = PreflightPhase::Admit;
                }
            }
            PreflightPhase::Admit => return Ok(true),
        }
        Ok(false)
    }

    pub(super) fn allocation_charge(
        &self,
        inputs: usize,
        links: usize,
    ) -> Result<(usize, usize, usize)> {
        let mut bytes = self.backing;
        let shell = std::mem::size_of::<CollectedCursor>() + OWNED_ALLOCATION_PADDING
            + 16 + OWNED_ALLOCATION_PADDING // constant cursor identity
            + 2 * (16 + std::mem::size_of::<Vec<Arc<std::fs::File>>>() + OWNED_ALLOCATION_PADDING)
            + super::super::cleanup_worker::collected_release_ticket_charge();
        add_bytes(&mut bytes, array_bytes::<SelectionRow>(self.high)?)?;
        add_bytes(&mut bytes, array_bytes::<LinkChoice>(links)?)?;
        add_bytes(&mut bytes, array_bytes::<RetainedStaticTarget>(inputs)?)?;
        add_bytes(&mut bytes, array_bytes::<PairStamp>(inputs)?)?;
        add_bytes(&mut bytes, array_bytes::<Arc<std::fs::File>>(inputs)?)?;
        let mut batches = 0usize;
        for count in self.ranks {
            add_bytes(&mut bytes, array_bytes::<RegisteredLink>(count)?)?;
            batches = batches
                .checked_add(
                    count
                        .checked_add(3)
                        .ok_or_else(|| anyhow::anyhow!("collected chunk count overflow"))?
                        / 4,
                )
                .ok_or_else(|| anyhow::anyhow!("collected chunk count overflow"))?;
        }
        add_bytes(&mut bytes, array_bytes::<BatchTicket>(batches)?)?;
        add_bytes(
            &mut bytes,
            array_bytes::<Vec<(OwnedLink, super::super::ProducerProgram)>>(batches)?,
        )?;
        add_bytes(
            &mut bytes,
            batches
                .checked_mul(array_bytes::<(OwnedLink, super::super::ProducerProgram)>(
                    4,
                )?)
                .ok_or_else(|| anyhow::anyhow!("collected chunk backing overflow"))?,
        )?;
        add_bytes(
            &mut bytes,
            collected_allocation_charge(links, batches)
                .ok_or_else(|| anyhow::anyhow!("collected worker backing overflow"))?,
        )?;
        Ok((bytes, shell, batches))
    }
}
