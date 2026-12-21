//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/native_retirement.rs

use super::*;

impl NativeRetirement {
    #[allow(clippy::too_many_arguments)]
    pub(in crate::attach) fn prepare_collected_with(
        &mut self,
        owner: CollectedFinishQOwner<'_>,
        q: &CollectedFinishQ,
        scope: UProbeScope,
        input: &mut Option<RetainedRetirementInput>,
        reserver: &SemanticResourceReserver,
        links: &[RegisteredLink],
        retained: &BTreeMap<u32, RetainedStaticTarget>,
        pairs: &PairBook,
        worker: &CleanupWorker,
        read_events: impl FnOnce() -> Result<crate::events::EventsConsumptionCut>,
        read_discovery: impl FnOnce() -> Result<aya::maps::ring_buf::RingBufPositions>,
        work: usize,
    ) -> Result<RetirementProgress> {
        if work == 0 {
            return Ok(RetirementProgress::yielded());
        }
        anyhow::ensure!(
            matches!(
                scope,
                UProbeScope::AllProcesses | UProbeScope::OneProcess(_)
            ),
            "collected retirement requires an explicit retained process scope"
        );
        anyhow::ensure!(
            self.pending.is_none(),
            "ordinary native retirement already owns this Session"
        );
        if let Some(cursor) = &self.collected {
            anyhow::ensure!(
                !cursor.mutated
                    && (cursor.cancelling
                        || matches!(
                            cursor.phase,
                            CollectedPhase::Allocate(_)
                                | CollectedPhase::Rows
                                | CollectedPhase::Chunks
                                | CollectedPhase::Selection(_)
                                | CollectedPhase::LinkStart(_)
                                | CollectedPhase::LinkMember { .. }
                                | CollectedPhase::Validate(_)
                                | CollectedPhase::Prepared
                        )),
                "collected preparation has already ended"
            );
            anyhow::ensure!(
                input.is_none()
                    && cursor.q == q as *const _ as usize
                    && same_collected_scope(cursor.scope, scope)
                    && cursor.worker.belongs_to(worker)
                    && cursor.fence.matches(links, retained, pairs),
                "collected preparation owner/registry changed"
            );
        } else if let Some(preflight) = &self.preflight {
            anyhow::ensure!(
                input
                    .as_ref()
                    .is_some_and(|input| input.identity == preflight.input)
                    && preflight.q == q as *const _ as usize
                    && same_collected_scope(preflight.scope, scope)
                    && preflight.worker.belongs_to(worker)
                    && preflight.fence.matches(links, retained, pairs),
                "collected preflight input/owner/registry changed"
            );
        }
        let (payment, required) = if let Some(cursor) = &self.collected {
            (&cursor.original().storage, cursor.input_bytes)
        } else {
            (
                &input
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("collected caller input is missing"))?
                    .storage,
                0,
            )
        };
        anyhow::ensure!(
            reserver.covers(payment, required),
            "collected preparation refuses a foreign or undercharged retained payment"
        );
        validate_collected_q(&owner, q, read_events, read_discovery)?;
        if let Some(cursor) = &mut self.collected {
            if cursor.cancelling {
                return self.drive_collected_release(worker, false);
            }
            if let Err(_reason) = cursor.prepare_one(links, retained, worker) {
                cursor.cancelling = true;
                cursor.phase = CollectedPhase::Dispose(0);
            }
            return Ok(match cursor.phase {
                CollectedPhase::Prepared => {
                    cursor.progress(CollectedRetirementState::Prepared(cursor.ticket.clone()))
                }
                _ => cursor.progress(CollectedRetirementState::Preparing),
            });
        }
        let original = input
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("collected retirement lost caller input"))?;
        if self.preflight.is_none() {
            worker.collected_admission().map_err(anyhow::Error::msg)?;
            self.preflight = Some(CollectedPreflight {
                input: original.identity,
                q: q as *const _ as usize,
                scope,
                fence: RegistryFence::new(links, retained, pairs),
                worker: worker.identity(),
                phase: PreflightPhase::InputBase,
                sizing: SlotSizing::default(),
                bytes: 0,
                backing: 0,
                high: 0,
                ranks: [0; 10],
            });
            return Ok(RetirementProgress::preparing());
        }
        let preflight = self.preflight.as_mut().expect("current preflight");
        if !preflight.step(original, reserver, links, retained, pairs)? {
            return Ok(RetirementProgress::preparing());
        }
        // All original/deep capacities and the actual pool check precede
        // allocating a cursor, cloning any file, or taking caller ownership.
        anyhow::ensure!(
            reserver.covers(&original.storage, preflight.bytes),
            "input payment changed"
        );
        worker.collected_admission().map_err(anyhow::Error::msg)?;
        let (bytes, shell_bytes, batches) =
            preflight.allocation_charge(original.removed.len(), links.len())?;
        let storage = reserver
            .reserve(bytes)
            .map_err(|_| anyhow::anyhow!("collected retirement cursor budget refused"))?;
        let shell_storage = reserver
            .reserve(shell_bytes)
            .map_err(|_| anyhow::anyhow!("collected retirement shell budget refused"))?;
        // No fallible query/reservation remains before taking the SAME input.
        let preflight = self.preflight.take().expect("admitted original preflight");
        let ticket = CollectedRetirementTicket {
            owner: Arc::clone(&self.allocation),
            cursor: Arc::new(()),
        };
        let retention = CollectedCleanupRetention::new(storage, original.removed.len());
        let cursor = Box::new(CollectedCursor {
            input: input.take(),
            input_bytes: preflight.bytes,
            ticket,
            q: preflight.q,
            scope,
            fence: preflight.fence,
            worker: preflight.worker,
            phase: CollectedPhase::Allocate(0),
            high: preflight.high,
            ranks: preflight.ranks,
            max_batches: batches,
            rows: Vec::new(),
            choices: Vec::new(),
            buckets: std::array::from_fn(|_| Vec::new()),
            chunks: Vec::new(),
            tickets: Vec::new(),
            mutated: false,
            cancelling: false,
            files: Arc::new(Vec::new()),
            retention: Some(retention),
            release: None,
            shell_storage: Some(shell_storage),
        });
        let progress = cursor.progress(CollectedRetirementState::Preparing);
        self.collected = Some(cursor);
        Ok(progress)
    }

    pub(in crate::attach) fn cancel_collected_with(
        &mut self,
        input: Option<&RetainedRetirementInput>,
        ticket: Option<&CollectedRetirementTicket>,
        worker: &CleanupWorker,
        work: usize,
    ) -> Result<RetirementProgress> {
        if work == 0 {
            return Ok(RetirementProgress::yielded());
        }
        if let Some(preflight) = &self.preflight {
            anyhow::ensure!(
                ticket.is_none()
                    && input.is_some_and(|input| input.identity == preflight.input)
                    && preflight.worker.belongs_to(worker),
                "collected preparation cancellation is foreign"
            );
            self.preflight = None;
            return Ok(RetirementProgress {
                used: 1,
                state: CollectedRetirementState::Yielded,
                ticket: None,
            });
        }
        let cursor = self
            .collected
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("no collected cursor to cancel"))?;
        anyhow::ensure!(
            input.is_none()
                && ticket.is_some_and(|ticket| cursor.matches(ticket))
                && cursor.worker.belongs_to(worker),
            "collected cursor cancellation is foreign"
        );
        if cursor.mutated {
            // Task5 must add a separately authenticated bounded abort/drain
            // handoff before terminal success. Destruction/exit is no receipt.
            cursor.phase = CollectedPhase::Refused;
            return Ok(cursor.progress(CollectedRetirementState::RefusedRetained));
        }
        if !cursor.cancelling {
            cursor.cancelling = true;
            cursor.phase = CollectedPhase::Dispose(0);
        }
        self.drive_collected_release(worker, false)
    }

    pub(super) fn drive_collected_release(
        &mut self,
        worker: &CleanupWorker,
        closed: bool,
    ) -> Result<RetirementProgress> {
        let cursor = self.collected.as_mut().expect("current original cursor");
        anyhow::ensure!(
            closed || !cursor.mutated,
            "mutated retirement cannot return an untouched input"
        );
        anyhow::ensure!(
            cursor.worker.belongs_to(worker),
            "retained release worker is foreign"
        );
        match cursor.phase {
            CollectedPhase::Dispose(_) => {
                if cursor.dispose_one() {
                    cursor.phase = CollectedPhase::Release;
                }
            }
            CollectedPhase::Release => {
                // All variable plain backing and every completed native ticket
                // are gone. MOVE the actual guard: no foreground alias remains.
                let guard = cursor
                    .retention
                    .take()
                    .expect("original retained owner guard");
                match worker.submit_collected_release(guard) {
                    Ok(ticket) => {
                        cursor.release = Some(ticket);
                        cursor.phase = CollectedPhase::ReleasePending;
                    }
                    Err(failure) => {
                        worker.retain_unsubmitted(failure);
                        cursor.phase = CollectedPhase::Refused;
                    }
                }
            }
            CollectedPhase::ReleasePending => {
                let release = cursor
                    .release
                    .as_ref()
                    .expect("original retained release ticket");
                anyhow::ensure!(
                    release.belongs_to(worker),
                    "retained release receipt is foreign"
                );
                match release.status() {
                    BatchStatus::Released => return Ok(self.finish_collected(closed)),
                    BatchStatus::Pending if worker.running() => {}
                    BatchStatus::Pending | BatchStatus::Failed => {
                        cursor.phase = CollectedPhase::Refused
                    }
                }
            }
            CollectedPhase::Refused => {}
            _ => bail!("retained owner release is not ready"),
        }
        Ok(
            cursor.progress(if matches!(cursor.phase, CollectedPhase::Refused) {
                CollectedRetirementState::RefusedRetained
            } else if closed {
                CollectedRetirementState::Pending
            } else {
                CollectedRetirementState::Preparing
            }),
        )
    }

    pub(super) fn finish_collected(&mut self, closed: bool) -> RetirementProgress {
        let mut cursor = self.collected.take().expect("current collected cursor");
        let input = cursor.input.take().expect("same original removal input");
        let ticket = cursor.ticket.clone();
        let shell_storage = cursor.shell_storage.take();
        drop(cursor);
        drop(shell_storage);
        RetirementProgress {
            used: 1,
            state: if closed {
                CollectedRetirementState::Closed(input)
            } else {
                CollectedRetirementState::RefusedUntouched(input)
            },
            ticket: Some(ticket),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::attach) fn begin_collected_with(
        &mut self,
        owner: CollectedFinishQOwner<'_>,
        q: &CollectedFinishQ,
        scope: UProbeScope,
        ticket: &CollectedRetirementTicket,
        links: &mut Vec<RegisteredLink>,
        retained: &mut BTreeMap<u32, RetainedStaticTarget>,
        pairs: &mut PairBook,
        _gaps: &mut Retirements,
        worker: &CleanupWorker,
        mut transfer: impl FnMut(RegisteredLink) -> Result<Vec<OwnedLink>>,
        read_events: impl FnOnce() -> Result<crate::events::EventsConsumptionCut>,
        read_discovery: impl FnOnce() -> Result<aya::maps::ring_buf::RingBufPositions>,
        deferred: &BTreeSet<u32>,
        work: usize,
    ) -> Result<RetirementProgress> {
        if work == 0 {
            return Ok(RetirementProgress::yielded());
        }
        let cursor = self
            .collected
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("no prepared collected retirement"))?;
        anyhow::ensure!(
            cursor.matches(ticket)
                && cursor.q == q as *const _ as usize
                && same_collected_scope(cursor.scope, scope)
                && cursor.worker.belongs_to(worker)
                && cursor.fence.matches(links, retained, pairs),
            "collected transfer owner/registry changed"
        );
        validate_collected_q(&owner, q, read_events, read_discovery)?;
        if cursor.cancelling {
            return self.drive_collected_release(worker, false);
        }
        match cursor.phase {
            CollectedPhase::Prepared => {
                cursor.phase = CollectedPhase::Invalidate(0);
            }
            CollectedPhase::Invalidate(index) => {
                if let Some(slot) = cursor.original().removed.get(index).map(|slot| slot.index) {
                    if let Some(stamp) = pairs.take_collected_stamp(slot) {
                        cursor
                            .retention
                            .as_ref()
                            .expect("retained original guard")
                            .retain_stamp(stamp);
                    }
                    cursor.mutated = true;
                    cursor.fence.pair_state = pairs.collected_fence();
                    cursor.phase = CollectedPhase::Invalidate(index + 1);
                } else {
                    cursor.phase = CollectedPhase::Targets(0);
                }
            }
            CollectedPhase::Targets(index) => {
                if let Some(slot) = cursor.original().removed.get(index).map(|slot| slot.index) {
                    if let Some(target) = retained.remove(&slot) {
                        cursor
                            .retention
                            .as_ref()
                            .expect("retained original guard")
                            .retain_target(target);
                        cursor.fence.target_count = retained.len();
                        cursor.phase = CollectedPhase::Targets(index + 1);
                    } else {
                        cursor.phase = CollectedPhase::Refused;
                    }
                } else {
                    cursor.phase = CollectedPhase::Extract(cursor.choices.len());
                }
            }
            CollectedPhase::Extract(end) => {
                if end == 0 {
                    cursor.phase = CollectedPhase::Transfer { rank: 0, chunk: 0 };
                } else {
                    let index = end - 1;
                    // A selected link that still holds a deferred slot keeps
                    // its physical close for the terminal detach: skipping
                    // from the back preserves the choice/link alignment.
                    let skip_deferred = links.get(index).is_some_and(|link| {
                        link.slots().iter().any(|slot| deferred.contains(slot))
                    });
                    if cursor.choices[index].selected && !skip_deferred {
                        let original = links.swap_remove(index);
                        let rank = DetachOrder.rank(&original.producer()) as usize;
                        cursor.buckets[rank].push(original);
                        cursor.fence.link_count = links.len();
                    }
                    cursor.phase = CollectedPhase::Extract(index);
                }
            }
            CollectedPhase::Transfer { rank, chunk } => {
                if rank == 10 {
                    cursor.phase = CollectedPhase::Pending(0);
                } else if cursor.buckets[rank].is_empty() {
                    cursor.phase = if cursor.chunks.get(chunk).is_none_or(Vec::is_empty) {
                        CollectedPhase::Transfer {
                            rank: rank + 1,
                            chunk,
                        }
                    } else {
                        CollectedPhase::Submit {
                            rank: rank + 1,
                            chunk,
                        }
                    };
                } else if worker.collected_admission().is_err() {
                    cursor.phase = CollectedPhase::Refused;
                } else {
                    let original = cursor.buckets[rank].pop().expect("original rank member");
                    let producer = original.producer();
                    match transfer(original) {
                        Ok(mut owned) if owned.len() == 1 => {
                            cursor.chunks[chunk]
                                .push((owned.pop().expect("one static owning payload"), producer));
                            if cursor.chunks[chunk].len() == 4 {
                                cursor.phase = CollectedPhase::Submit { rank, chunk };
                            }
                        }
                        Err(error) => {
                            worker.note_transfer_failed(1);
                            cursor.phase = CollectedPhase::Refused;
                            return Err(
                                error.context("transferring original collected static ownership")
                            );
                        }
                        Ok(owned) => {
                            worker.note_transfer_failed(owned.len().max(1));
                            // A violated one-payload static leaf contract is
                            // uncertain, never a foreground close opportunity.
                            std::mem::forget((
                                owned,
                                Arc::clone(
                                    cursor.retention.as_ref().expect("native ownership guard"),
                                ),
                            ));
                            cursor.phase = CollectedPhase::Refused;
                        }
                    }
                }
            }
            CollectedPhase::Submit { rank, chunk } => {
                let payloads = std::mem::take(&mut cursor.chunks[chunk]);
                match worker.submit_collected(
                    payloads,
                    Arc::clone(&cursor.files),
                    Arc::clone(cursor.retention.as_ref().expect("native ownership guard")),
                ) {
                    Ok(batch) => {
                        cursor.tickets.push(batch);
                        cursor.phase = CollectedPhase::Transfer {
                            rank,
                            chunk: chunk + 1,
                        };
                    }
                    Err(failure) => {
                        worker.retain_unsubmitted(failure);
                        cursor.phase = CollectedPhase::Refused;
                    }
                }
            }
            CollectedPhase::Pending(_) => {
                return Ok(cursor.progress(CollectedRetirementState::Pending));
            }
            CollectedPhase::Refused => {
                return Ok(cursor.progress(CollectedRetirementState::RefusedRetained));
            }
            _ => bail!("collected retirement is not prepared for transfer"),
        }
        Ok(cursor.progress(match cursor.phase {
            CollectedPhase::Pending(_) => CollectedRetirementState::Pending,
            CollectedPhase::Refused => CollectedRetirementState::RefusedRetained,
            _ => CollectedRetirementState::Transferring,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::attach) fn poll_collected_with(
        &mut self,
        owner: CollectedFinishQOwner<'_>,
        q: &CollectedFinishQ,
        ticket: &CollectedRetirementTicket,
        worker: &CleanupWorker,
        read_events: impl FnOnce() -> Result<crate::events::EventsConsumptionCut>,
        read_discovery: impl FnOnce() -> Result<aya::maps::ring_buf::RingBufPositions>,
        work: usize,
    ) -> Result<RetirementProgress> {
        if work == 0 {
            return Ok(RetirementProgress::yielded());
        }
        let cursor = self
            .collected
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("no collected batch to poll"))?;
        anyhow::ensure!(
            cursor.matches(ticket)
                && cursor.q == q as *const _ as usize
                && cursor.worker.belongs_to(worker),
            "collected poll ticket/Q/worker is foreign"
        );
        validate_collected_q(&owner, q, read_events, read_discovery)?;
        match cursor.phase {
            CollectedPhase::Pending(index) => {
                if let Some(batch) = cursor.tickets.get(index) {
                    anyhow::ensure!(
                        batch.belongs_to(worker),
                        "collected receipt belongs to another worker"
                    );
                    match batch.status() {
                        BatchStatus::Pending if worker.running() => {}
                        BatchStatus::Released => cursor.phase = CollectedPhase::Pending(index + 1),
                        BatchStatus::Pending | BatchStatus::Failed => {
                            cursor.phase = CollectedPhase::Refused
                        }
                    }
                } else {
                    cursor.phase = CollectedPhase::Dispose(0);
                }
            }
            CollectedPhase::Dispose(_)
            | CollectedPhase::Release
            | CollectedPhase::ReleasePending => {
                let closed = !cursor.cancelling;
                return self.drive_collected_release(worker, closed);
            }
            CollectedPhase::Refused => {
                return Ok(cursor.progress(CollectedRetirementState::RefusedRetained));
            }
            _ => bail!("collected original batch has not been submitted"),
        }
        Ok(cursor.progress(match cursor.phase {
            CollectedPhase::Refused => CollectedRetirementState::RefusedRetained,
            _ => CollectedRetirementState::Pending,
        }))
    }

    pub(in crate::attach) fn program_to_validate(
        &self,
        links: &[RegisteredLink],
    ) -> Option<&'static str> {
        let index = match (&self.preflight, &self.collected) {
            (Some(preflight), _) => match preflight.phase {
                PreflightPhase::Registry(index) => index,
                _ => return None,
            },
            (_, Some(cursor)) => match cursor.phase {
                CollectedPhase::LinkStart(index) => index,
                _ => return None,
            },
            _ => return None,
        };
        match links.get(index) {
            Some(RegisteredLink::UProbe { program, .. }) => Some(*program),
            _ => None,
        }
    }
}
