//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/metrics/counter_projection.rs

use super::*;

impl CaptureCollection {
    pub(crate) fn new(inputs: Option<CounterCaptureInputs>) -> Self {
        Self {
            counter: inputs
                .map(|inputs| CounterCapture::new(inputs.mode, inputs.limits, inputs.reserve)),
            acquired: 0,
            last_counter: None,
        }
    }

    pub(crate) fn fresh(
        &mut self,
        session: &crate::attach::Session,
        plan: &AttachPlan,
        pins: &PinnedObjects,
        profile: bool,
    ) -> anyhow::Result<CaptureSnapshot> {
        self.acquire(session, plan, pins, profile, false)
    }

    pub(crate) fn terminal(
        &mut self,
        session: &crate::attach::Session,
        plan: &AttachPlan,
        pins: &PinnedObjects,
        profile: bool,
    ) -> anyhow::Result<CaptureSnapshot> {
        self.acquire(session, plan, pins, profile, true)
    }

    pub(super) fn acquire(
        &mut self,
        session: &crate::attach::Session,
        plan: &AttachPlan,
        pins: &PinnedObjects,
        profile: bool,
        terminal: bool,
    ) -> anyhow::Result<CaptureSnapshot> {
        // Stopped while loading: the counters were never set up.
        if self.counter.is_some() && session.stopped_before_attach() {
            return Ok(CaptureSnapshot::empty());
        }
        // A new scoped, opaque binding comes only from actual preparation.
        let binding = session.counter_reader_binding();
        let legacy = || -> anyhow::Result<(Vec<SlotReport>, KernelEvidence, LegacyReadGaps)> {
            // Existing live/terminal read order; failures tagged per step.
            let (reports, slots, kernel) = if terminal {
                let (reports, slots) =
                    super::super::read(session, plan).map_err(LegacyReadFailure::slots)?;
                let kernel =
                    super::super::kernel_evidence(session).map_err(LegacyReadFailure::kernel)?;
                (reports, slots, kernel)
            } else {
                let kernel =
                    super::super::kernel_evidence(session).map_err(LegacyReadFailure::kernel)?;
                let (reports, slots) =
                    super::super::read(session, plan).map_err(LegacyReadFailure::slots)?;
                (reports, slots, kernel)
            };
            let gaps = legacy_read::gaps(slots, &kernel, plan.slots.len() as u64);
            Ok((reports, kernel, gaps))
        };
        // Counter reports have no name for one unread cell.
        let whole_kernel = || {
            let kernel = super::super::kernel_evidence(session)?;
            anyhow::ensure!(kernel.unknown_cells == 0, "kernel evidence cell unread");
            Ok(kernel)
        };
        if terminal {
            self.terminal_with(
                plan,
                pins,
                profile,
                binding,
                super::super::counter_reader::read_bound,
                legacy,
                session.counter_collection_generation(),
                whole_kernel,
            )
        } else {
            self.fresh_with(
                plan,
                pins,
                profile,
                binding,
                super::super::counter_reader::read_bound,
                legacy,
                session.counter_collection_generation(),
                whole_kernel,
            )
        }
    }

    // I/O-only injection stays private. Production callers cannot supply an
    // arbitrary retained read paired with a newly selected plan. The
    // session's collection generation and a kernel-evidence source feed
    // the zero-endpoint bypass, which publishes no bank rows but must
    // still report measured kernel evidence under the real generation.
    /// Seals a terminal read failure with no snapshot behind it as a
    /// degraded snapshot: no aggregate rows, the failed read's finite
    /// name, and the read error kept for the nonzero exit after the
    /// report publishes.
    pub(super) fn degraded_terminal(
        &self,
        error: anyhow::Error,
        kernel: impl FnOnce() -> anyhow::Result<KernelEvidence>,
    ) -> CaptureSnapshot {
        let message = format!("{error:#}");
        if let Some(legacy) = error.downcast_ref::<LegacyReadFailure>() {
            return CaptureSnapshot::degraded_legacy(legacy.name(), message);
        }
        let (failure, attempted) = self
            .last_counter
            .clone()
            .map(|failed| {
                (
                    failed.failure().map_or("unavailable", CounterFailure::name),
                    failed.kernel_evidence(),
                )
            })
            .unwrap_or(("unavailable", None));
        let kernel = attempted
            .or_else(|| kernel().ok())
            .unwrap_or_else(KernelEvidence::unknown);
        CaptureSnapshot::degraded_counter(failure, kernel, message)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn fresh_with<B>(
        &mut self,
        plan: &AttachPlan,
        pins: &PinnedObjects,
        profile: bool,
        binding: Result<Option<B>, crate::attach::counter_banks::BankRefusal>,
        acquire: impl FnOnce(
            B,
            &AttachPlan,
            &PinnedObjects,
            CounterLimits,
            &SemanticResourceReserver,
        ) -> Result<CounterRead, ReadStage>,
        legacy: impl FnOnce() -> anyhow::Result<(Vec<SlotReport>, KernelEvidence, LegacyReadGaps)>,
        generation: NonZeroU64,
        kernel: impl FnOnce() -> anyhow::Result<KernelEvidence>,
    ) -> anyhow::Result<CaptureSnapshot> {
        match binding {
            Ok(None) => {
                if self.counter.is_some() {
                    anyhow::bail!("counter collection requires its prepared Session binding");
                }
                let legacy_started_ns = crate::attach::monotonic_ns();
                let (reports, mut kernel, mut gaps) = legacy()?;
                if !profile {
                    kernel.ring_loss = 0;
                    kernel.unknown_cells &= !super::super::LEGACY_UNKNOWN_RING_LOSS;
                    gaps.unknown_evidence = kernel.unknown_cells;
                }
                self.acquired += 1;
                Ok(CaptureSnapshot {
                    data: CaptureData::Legacy(reports, kernel, gaps),
                    new_acquisition: true,
                    snapshot_failure: None,
                    terminal_error: None,
                    legacy_started_ns,
                })
            }
            binding => {
                if self.counter.is_none() {
                    let failure = match &binding {
                        Err(crate::attach::counter_banks::BankRefusal::Quarantined) => {
                            "bank_quarantined"
                        }
                        Err(_) => "bank_routing",
                        _ => "owner limits and reserver required",
                    };
                    anyhow::bail!("prepared counter collection unavailable ({failure})");
                }
                // Zero endpoints with a healthy binding is a normal capture:
                // nothing to count, nothing stale. Bypass banks and the
                // collector; later growth still starts from no baseline.
                // The bypass still reads kernel evidence: the lifecycle
                // programs are attached, so identity tickets and owner
                // accounting move even with nothing to count. A read
                // error fails loudly instead of publishing zeros.
                if plan.slots.is_empty() && matches!(&binding, Ok(Some(_))) {
                    let counter = self.counter.as_mut().expect("owner inputs checked above");
                    let mode = counter.mode;
                    let discontinuity = counter.discontinuity;
                    let reserve = counter.collector.reserver();
                    let kernel = kernel().map_err(|_| {
                        anyhow::anyhow!("counter collection unavailable (kernel_evidence)")
                    })?;
                    let reservation = ReadReservation::reserve(0, 0, reserve).map_err(|_| {
                        anyhow::anyhow!("counter collection unavailable (read_budget)")
                    })?;
                    let read = CounterRead::new(
                        generation,
                        mode,
                        None,
                        Ok(Vec::new()),
                        CounterHealth::default(),
                        kernel,
                        reservation,
                    )
                    .map_err(|stage| {
                        anyhow::anyhow!(
                            "counter collection unavailable ({})",
                            CounterFailure::Read(stage).name()
                        )
                    })?;
                    let (reports, storage) =
                        stage_projection(plan, pins, &read, reserve).map_err(|failure| {
                            anyhow::anyhow!("counter collection unavailable ({})", failure.name())
                        })?;
                    let rv_lower_bound = read.view().rv_lower_bound;
                    let snapshot = CounterSnapshot {
                        data: Some(Arc::new(Projection {
                            source: read,
                            reports,
                            observation: CounterObservation::Initial,
                            _storage: storage,
                        })),
                        failure: None,
                        attempted_kernel: Some(kernel),
                        discontinuity,
                        bank_gaps: CounterGaps::default(),
                        rv_lower_bound,
                    };
                    self.last_counter = Some(snapshot.clone());
                    let snapshot = CaptureSnapshot::from_counter(snapshot);
                    if snapshot.is_ok() {
                        self.acquired += 1;
                    }
                    return snapshot;
                }
                let counter = self.counter.as_mut().expect("owner inputs checked above");
                let snapshot =
                    counter.fresh_with(plan, pins, |plan, pins, limits, reserve| match binding {
                        Ok(Some(binding)) => acquire(binding, plan, pins, limits, reserve),
                        Err(crate::attach::counter_banks::BankRefusal::Quarantined) => {
                            Err(ReadStage::BankQuarantined)
                        }
                        Err(_) => Err(ReadStage::BankRouting),
                        Ok(None) => unreachable!("ordinary binding was handled above"),
                    });
                self.last_counter = Some(snapshot.clone());
                let snapshot = CaptureSnapshot::from_counter(snapshot);
                if snapshot.is_ok() {
                    self.acquired += 1;
                }
                snapshot
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn terminal_with<B>(
        &mut self,
        plan: &AttachPlan,
        pins: &PinnedObjects,
        profile: bool,
        binding: Result<Option<B>, crate::attach::counter_banks::BankRefusal>,
        acquire: impl FnOnce(
            B,
            &AttachPlan,
            &PinnedObjects,
            CounterLimits,
            &SemanticResourceReserver,
        ) -> Result<CounterRead, ReadStage>,
        legacy: impl FnOnce() -> anyhow::Result<(Vec<SlotReport>, KernelEvidence, LegacyReadGaps)>,
        generation: NonZeroU64,
        kernel: impl FnOnce() -> anyhow::Result<KernelEvidence> + Clone,
    ) -> anyhow::Result<CaptureSnapshot> {
        // Always acquire, observe and project again. A failed terminal read
        // publishes the last good snapshot as stale with its failure name;
        // a failed terminal read with no snapshot behind it seals a
        // degraded report naming the failed read instead of failing the
        // run's report.
        let kernel_fallback = kernel.clone();
        let snapshot = self.fresh_with(
            plan, pins, profile, binding, acquire, legacy, generation, kernel,
        );
        match snapshot {
            Ok(snapshot) => Ok(snapshot),
            Err(error) => {
                if self.acquired == 0 {
                    Ok(self.degraded_terminal(error, kernel_fallback))
                } else {
                    Err(error)
                }
            }
        }
    }
}
