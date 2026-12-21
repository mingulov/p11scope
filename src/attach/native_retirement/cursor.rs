//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/native_retirement.rs

use super::*;

pub(super) fn next_target(
    retained: &BTreeMap<u32, RetainedStaticTarget>,
    after: Option<u32>,
) -> Option<(u32, &RetainedStaticTarget)> {
    use std::ops::Bound::{Excluded, Unbounded};
    match after {
        None => retained.first_key_value(),
        Some(after) => retained.range((Excluded(after), Unbounded)).next(),
    }
    .map(|(index, target)| (*index, target))
}

#[derive(Default)]
pub(super) struct SelectionRow {
    pub(super) requested: Option<usize>,
    pub(super) entry: Option<RegistrationId>,
    pub(super) return_: Option<RegistrationId>,
}

pub(super) struct LinkChoice {
    pub(super) selected: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CollectedPhase {
    Allocate(u8),
    Rows,
    Chunks,
    Selection(usize),
    LinkStart(usize),
    LinkMember {
        link: usize,
        member: usize,
        chosen: usize,
    },
    Validate(usize),
    Prepared,
    Invalidate(usize),
    Targets(usize),
    Extract(usize),
    Transfer {
        rank: usize,
        chunk: usize,
    },
    Submit {
        rank: usize,
        chunk: usize,
    },
    Pending(usize),
    Dispose(u8),
    Release,
    ReleasePending,
    Refused,
}

pub(super) type CollectedPayload = (OwnedLink, super::super::ProducerProgram);

pub(super) type CollectedChunk = Vec<CollectedPayload>;

pub(super) struct CollectedCursor {
    pub(super) input: Option<RetainedRetirementInput>,
    pub(super) input_bytes: usize,
    pub(super) ticket: CollectedRetirementTicket,
    // Address is a refusal-only cache fence. Every call must additionally
    // validate the borrowed original Q, its real domains and ring bounds.
    pub(super) q: usize,
    pub(super) scope: UProbeScope,
    pub(super) fence: RegistryFence,
    pub(super) worker: CleanupWorkerIdentity,
    pub(super) phase: CollectedPhase,
    pub(super) high: usize,
    pub(super) ranks: [usize; 10],
    pub(super) max_batches: usize,
    pub(super) rows: Vec<SelectionRow>,
    pub(super) choices: Vec<LinkChoice>,
    pub(super) buckets: [Vec<RegisteredLink>; 10],
    pub(super) chunks: Vec<CollectedChunk>,
    pub(super) tickets: Vec<BatchTicket>,
    pub(super) mutated: bool,
    pub(super) cancelling: bool,
    pub(super) files: super::super::cleanup_worker::FileLeases,
    // Last: all cursor/deep backing is released before its paid guard.
    pub(super) retention: Option<Arc<CollectedCleanupRetention>>,
    pub(super) release: Option<BatchTicket>,
    // This independent constant charge outlives the background backing
    // release. It is taken out before the Box is freed, then refunded.
    pub(super) shell_storage: Option<ResourceLease>,
}

impl CollectedCursor {
    pub(super) fn progress(&self, state: CollectedRetirementState) -> RetirementProgress {
        RetirementProgress {
            used: 1,
            state,
            ticket: Some(self.ticket.clone()),
        }
    }
    pub(super) fn matches(&self, ticket: &CollectedRetirementTicket) -> bool {
        Arc::ptr_eq(&self.ticket.owner, &ticket.owner)
            && Arc::ptr_eq(&self.ticket.cursor, &ticket.cursor)
    }
    pub(super) fn original(&self) -> &RetainedRetirementInput {
        self.input.as_ref().expect("original input retained")
    }

    pub(super) fn prepare_one(
        &mut self,
        links: &[RegisteredLink],
        retained: &BTreeMap<u32, RetainedStaticTarget>,
        worker: &CleanupWorker,
    ) -> Result<()> {
        match self.phase {
            CollectedPhase::Allocate(0) => {
                self.rows = Vec::with_capacity(self.high);
                self.phase = CollectedPhase::Allocate(1);
            }
            CollectedPhase::Allocate(1) => {
                self.choices = Vec::with_capacity(links.len());
                self.phase = CollectedPhase::Allocate(2);
            }
            CollectedPhase::Allocate(2) => {
                self.chunks = Vec::with_capacity(self.max_batches);
                self.phase = CollectedPhase::Allocate(3);
            }
            CollectedPhase::Allocate(3) => {
                self.tickets = Vec::with_capacity(self.max_batches);
                self.phase = CollectedPhase::Allocate(4);
            }
            CollectedPhase::Allocate(index @ 4..=13) => {
                let rank = index as usize - 4;
                self.buckets[rank] = Vec::with_capacity(self.ranks[rank]);
                self.phase = if index == 13 {
                    CollectedPhase::Rows
                } else {
                    CollectedPhase::Allocate(index + 1)
                };
            }
            CollectedPhase::Rows => {
                if self.rows.len() < self.high {
                    self.rows.push(SelectionRow::default());
                } else {
                    self.phase = CollectedPhase::Chunks;
                }
            }
            CollectedPhase::Chunks => {
                if self.chunks.len() < self.max_batches {
                    self.chunks.push(Vec::with_capacity(4));
                } else {
                    self.phase = CollectedPhase::Selection(0);
                }
            }
            CollectedPhase::Selection(index) => {
                if let Some(slot) = self.original().removed.get(index) {
                    let slot_index = slot.index as usize;
                    anyhow::ensure!(
                        self.rows[slot_index].requested.replace(index).is_none(),
                        "collected retirement repeats a selected original"
                    );
                    self.phase = CollectedPhase::Selection(index + 1);
                } else {
                    self.phase = CollectedPhase::LinkStart(0);
                }
            }
            CollectedPhase::LinkStart(index) => {
                if links.get(index).is_some() {
                    self.choices.push(LinkChoice { selected: false });
                    self.phase = CollectedPhase::LinkMember {
                        link: index,
                        member: 0,
                        chosen: 0,
                    };
                } else {
                    self.phase = CollectedPhase::Validate(0);
                }
            }
            CollectedPhase::LinkMember {
                link,
                member,
                chosen,
            } => {
                let original = &links[link];
                if let Some(index) = original.slots().get(member) {
                    let mut selected = chosen;
                    if let Some(row) = self
                        .rows
                        .get_mut(*index as usize)
                        .filter(|row| row.requested.is_some())
                    {
                        let (program, registration) = match original {
                            RegisteredLink::UProbe {
                                program,
                                registration,
                                ..
                            } => (*program, *registration),
                            RegisteredLink::MultiUProbe {
                                program,
                                registration,
                                fds,
                                ..
                            } if !fds.is_empty() => (*program, *registration),
                            _ => bail!(
                                "collected retirement selected an unsupported native original"
                            ),
                        };
                        let registration = registration
                            .ok_or_else(|| anyhow::anyhow!("original registration is missing"))?;
                        let side = super::super::static_probe_side(program).ok_or_else(|| {
                            anyhow::anyhow!("collected retirement selected a nonstatic producer")
                        })?;
                        let place = match side {
                            ProbeSide::Entry => &mut row.entry,
                            ProbeSide::Return => &mut row.return_,
                        };
                        anyhow::ensure!(
                            place.replace(registration).is_none(),
                            "collected retirement has duplicate original sides"
                        );
                        selected += 1;
                    }
                    self.phase = CollectedPhase::LinkMember {
                        link,
                        member: member + 1,
                        chosen: selected,
                    };
                } else {
                    anyhow::ensure!(
                        chosen == 0 || chosen == original.slots().len(),
                        "collected retirement refuses a partial original Multi group"
                    );
                    self.choices[link].selected = chosen != 0;
                    self.phase = CollectedPhase::LinkStart(link + 1);
                }
            }
            CollectedPhase::Validate(index) => {
                if let Some(slot) = self.original().removed.get(index) {
                    let row = &self.rows[slot.index as usize];
                    anyhow::ensure!(
                        row.entry.is_some() && row.return_.is_some() && row.entry != row.return_,
                        "collected retirement has no exact original pair"
                    );
                    let target = retained
                        .get(&slot.index)
                        .ok_or_else(|| anyhow::anyhow!("original target is missing"))?;
                    anyhow::ensure!(
                        target.slot.index == slot.index && held_target_valid_without_copy(target),
                        "collected retirement original held target changed"
                    );
                    self.retention
                        .as_ref()
                        .expect("precharged retained owner")
                        .retain_file(target.retirement_lease().expect("validated held file"));
                    self.phase = CollectedPhase::Validate(index + 1);
                } else {
                    worker.collected_admission().map_err(anyhow::Error::msg)?;
                    self.phase = CollectedPhase::Prepared;
                }
            }
            CollectedPhase::Prepared => {}
            _ => bail!("collected preparation phase already ended"),
        }
        Ok(())
    }

    pub(super) fn dispose_one(&mut self) -> bool {
        let CollectedPhase::Dispose(step) = self.phase else {
            return false;
        };
        match step {
            0 => {
                if self.tickets.pop().is_none() {
                    self.tickets = Vec::new();
                    self.phase = CollectedPhase::Dispose(1);
                }
            }
            1 => {
                if self.chunks.pop().is_none() {
                    self.chunks = Vec::new();
                    self.phase = CollectedPhase::Dispose(2);
                }
            }
            2 => {
                if self.rows.pop().is_none() {
                    self.rows = Vec::new();
                    self.phase = CollectedPhase::Dispose(3);
                }
            }
            3 => {
                if self.choices.pop().is_none() {
                    self.choices = Vec::new();
                    self.phase = CollectedPhase::Dispose(4);
                }
            }
            4..=13 => {
                let rank = (step - 4) as usize;
                debug_assert!(self.buckets[rank].is_empty());
                self.buckets[rank] = Vec::new();
                self.phase = CollectedPhase::Dispose(step + 1);
            }
            14 => return true,
            _ => unreachable!(),
        }
        false
    }
}

pub(super) fn held_target_valid_without_copy(target: &RetainedStaticTarget) -> bool {
    use std::os::fd::AsRawFd as _;
    let Some(held) = &target.held else {
        return false;
    };
    let raw = target.path.as_os_str().as_encoded_bytes();
    let Some(number) = raw
        .strip_prefix(b"/proc/self/fd/")
        .filter(|number| !number.is_empty() && number.len() <= 10)
    else {
        return false;
    };
    let fd = number.iter().try_fold(0i32, |value, byte| {
        byte.is_ascii_digit().then_some(())?;
        value.checked_mul(10)?.checked_add(i32::from(*byte - b'0'))
    });
    fd == Some(held.borrowed_file_and_digest().0.as_raw_fd())
        && target.abi == held.abi()
        && held.check_unchanged() == Ok(true)
}

pub(super) fn same_collected_scope(left: UProbeScope, right: UProbeScope) -> bool {
    match (left, right) {
        (UProbeScope::AllProcesses, UProbeScope::AllProcesses) => true,
        (UProbeScope::OneProcess(left), UProbeScope::OneProcess(right)) => left == right,
        _ => false,
    }
}

pub(super) fn validate_collected_q(
    owner: &CollectedFinishQOwner<'_>,
    q: &CollectedFinishQ,
    read_events: impl FnOnce() -> Result<crate::events::EventsConsumptionCut>,
    read_discovery: impl FnOnce() -> Result<aya::maps::ring_buf::RingBufPositions>,
) -> Result<()> {
    super::super::validate_collected_finish_q_owner(owner, &q.producers, q.grant.as_ref())?;
    anyhow::ensure!(
        owner.gate.quiescent() && q.matches_owner(owner.producers, owner.discovery),
        "collected retirement requires the original stopped Session Q"
    );
    let events = read_events()?;
    let discovery = read_discovery()?;
    anyhow::ensure!(
        q.covers_events_bounds(&events)
            && events.producer_bound() == q.events_stop()
            && discovery.capacity == q.discovery_positions.capacity
            && discovery.producer == q.discovery_stop()
            && discovery.consumer >= q.discovery_positions.consumer
            && discovery.consumer <= discovery.producer
            && discovery.consumer.is_multiple_of(8)
            && owner.gate.quiescent(),
        "collected retirement producer bounds moved after Q"
    );
    Ok(())
}
