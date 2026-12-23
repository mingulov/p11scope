//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach.rs

use super::*;

pub(crate) use self::finish_q::*;
pub(crate) use self::sealing::*;
pub(crate) use self::starting::*;

mod drains;
mod finish_q;
mod preparation;
mod preservation;
mod sealing;
mod starting;

pub(super) fn attach_lifecycle_with<S, T>(
    state: &mut S,
    mut attach: impl FnMut(&mut S, &'static str) -> Result<T>,
    mut detach: impl FnMut(&mut S, &'static str, T) -> Result<()>,
) -> Result<Vec<T>> {
    let mut links = Vec::new();
    for program in ["sched_process_exec", "sched_process_exit", "task_newtask"] {
        match attach(state, program) {
            Ok(link) => links.push((program, link)),
            Err(error) => {
                let mut rollback_errors = Vec::new();
                for (attached_program, link) in links.into_iter().rev() {
                    if let Err(rollback) = detach(state, attached_program, link) {
                        rollback_errors
                            .push(format!("rolling back {attached_program}: {rollback:#}"));
                    }
                }
                let error = error.context(format!("attaching required {program}"));
                return if rollback_errors.is_empty() {
                    Err(error)
                } else {
                    Err(error.context(format!(
                        "lifecycle rollback failures: {}",
                        rollback_errors.join("; ")
                    )))
                };
            }
        }
    }
    Ok(links.into_iter().map(|(_, link)| link).collect())
}

pub(super) fn read_pid_health_with(
    ebpf: &Ebpf,
    health: &mut pid_continuity::OwnerHealth,
    prepared_owner_limit: u64,
    tap: &PidLifecycleTap,
) -> std::result::Result<u64, PidContinuityRefusal> {
    let owner = (|| -> Result<ThreadOwnerControl> {
        let control: Array<_, ThreadOwnerControl> = Array::try_from(
            crate::bpf_maps::identity_controls::thread_owner::map(ebpf).context("OWNER_CTL map")?,
        )?;
        Ok(control.get(&0, 0)?)
    })()
    .map_err(|_| PidContinuityRefusal::Unavailable);
    let loss = (|| -> Result<u64> {
        let counters: PerCpuArray<_, u64> = PerCpuArray::try_from(
            crate::bpf_maps::counters::discovery::map(ebpf).context("COUNTERS map")?,
        )?;
        pid_continuity::checked_discovery_loss(
            counters
                .get(&DISCOVERY_COUNTER_RING_LOSS, 0)?
                .iter()
                .copied(),
        )
        .map_err(|reason| anyhow!("PID continuity loss: {reason:?}"))
    })()
    .map_err(|_| PidContinuityRefusal::Loss);
    health.check(owner, loss, prepared_owner_limit, tap)
}

/// Shed the transient startup grant once attach is complete: a multi
/// session whose dynamic probes link drops `CAP_SYS_ADMIN` (no
/// `perf_event_open` remains past attach — measured lane F15: dynamic
/// links need `CAP_BPF`+`CAP_PERFMON`, never sysadmin); a singles
/// session, or a multi session whose dynamics stay on perf (an unproven
/// pid filter), keeps it for dynamic perf re-attach. An owned `run`
/// session (`owned`) never sheds when it holds `CAP_SYS_ADMIN`; a
/// setcap `run` needs none (bisected to be50cad25; controller ruling
/// 2026-11-08, F1). The stored return-probe approval is re-keyed to the
/// post-shed context when the shed provably changed only capabilities,
/// so the next attach's admission check reuses it instead of re-running
/// the self-probe (whose forked child would exit unlisted and count a
/// descendant gap). The sets come from `capget`,
/// never `/proc` (a broken `/proc` must not zero the shed).
/// The shed is per-thread, so the pre-spawned cleanup worker sheds to
/// the same keep. Sets already at keep skip the drop entirely (no
/// `capset`, no worker shed, no re-key), so a post-shed hook fires only
/// for a capture that actually shed. Fail-closed like the startup drop.
pub(crate) fn drop_post_setup_capabilities_for(
    backend: AttachBackend,
    dynamic_multi: bool,
    owned: bool,
    worker: Option<&CleanupWorker>,
    retained: &mut Option<crate::uretprobe_hazard::ReturnProbeAdmission>,
) -> std::io::Result<()> {
    if owned {
        return Ok(());
    }
    let multi = backend == AttachBackend::Multi;
    if !multi || !dynamic_multi {
        return Ok(());
    }
    let sets = crate::caps::read_sets_via_capget()?;
    let keep = crate::caps::post_setup_keep(multi, dynamic_multi, owned, sets.effective);
    if !crate::caps::post_setup_shed_needed(keep, sets) {
        return Ok(());
    }
    let snapshot = crate::uretprobe_hazard::pre_shed_snapshot();
    crate::caps::drop_to_keep(keep)?;
    if let Some(worker) = worker {
        worker.shed_to(keep)?;
    }
    crate::uretprobe_hazard::rekey_approval_to_current(retained, &snapshot);
    Ok(())
}

impl Session {
    pub(super) fn require_return_probe_admission(&mut self) -> Result<()> {
        crate::uretprobe_hazard::ensure_admission(&mut self.return_probe_admission)
            .map_err(crate::uretprobe_hazard::refusal_error)
    }

    #[cfg(feature = "h6-reexec-diagnostic")]
    pub(crate) fn reexec_diagnostic(&self) -> Option<reexec_diagnostic::Diagnostic> {
        self.reexec_diagnostic.clone()
    }

    pub(crate) const fn capture_policy(&self) -> CapturePolicy {
        self.policy
    }

    /// The session's stop-gate mapping.
    pub(crate) fn stop_gate(&self) -> &StopGate {
        &self.stop_gate
    }

    pub(super) fn read_pid_health(&mut self) -> std::result::Result<u64, PidContinuityRefusal> {
        let tap = self
            .pid_lifecycle
            .as_ref()
            .ok_or(PidContinuityRefusal::Unavailable)?;
        self.pid_owner.read(&self.ebpf, tap)
    }

    pub(crate) fn mutation_stopped(&self) -> bool {
        self.stop_gate.stop_requested()
            || self.producer_detach.started()
            || self.detach.producers_detached()
            || is_quarantine_stopped(self.detach.quarantine())
            || self.pid_owner.terminal()
            || self
                .pid_lifecycle
                .as_ref()
                .is_some_and(|tap| tap.facts().is_err())
    }

    /// Attaches every active target that this session has not already linked.
    /// The static `start` wrapper calls this once; live discovery supplies the
    /// same complete plan snapshot later without reloading or republishing maps.
    pub(crate) fn attach_plan(
        &mut self,
        plan: &AttachPlan,
        objects: &PinnedObjects,
        ended: &BTreeSet<crate::plan::AttachKey>,
    ) -> Result<()> {
        if !objects.check_unchanged().map_err(anyhow::Error::msg)? {
            return Err(PinnedProviderChanged.into());
        }
        let targets: Vec<_> = plan
            .slots
            .iter()
            .filter(|slot| plan.is_active(slot.index) && !self.has_slot_link(slot.index))
            .cloned()
            .collect();
        let _ = self.attach_targets(&targets, objects, ended)?;
        if !objects.check_unchanged().map_err(anyhow::Error::msg)? {
            return Err(PinnedProviderChangedWhileAttaching.into());
        }
        Ok(())
    }

    /// The bound the next `EVENTS` poll gets — see `events::poll_quantum`.
    pub fn live_poll_quantum(&self) -> Option<usize> {
        events::poll_quantum(self.detach.producers_detached())
    }

    /// Whether every producer detached: live drains re-poll within the
    /// tick budget, the terminal drain takes one explicitly bounded poll.
    pub(crate) fn producers_detached(&self) -> bool {
        self.detach.producers_detached()
    }

    pub(crate) fn diagnostic() -> Result<Self> {
        // Multi where the host proves link_create: the self-probe links
        // instead of opening a perf event, so doctor needs no
        // CAP_SYS_ADMIN at any paranoid. Only the host verdict gates
        // this — the probe attaches and detaches without measuring
        // delivery, so pid-filter coverage is irrelevant. Singles keeps
        // today's behavior on pre-multi hosts.
        let backend = match require_multi_capable_host() {
            Ok(_) => AttachBackend::Multi,
            Err(_) => AttachBackend::Singles,
        };
        Self::start_inner(
            &Scope::Pid(std::process::id()),
            CapturePolicy::Allowlisted,
            None,
            None,
            None,
            backend,
            None,
            None,
            None,
            false,
            false,
            host_stats_slots(),
        )
    }

    pub(crate) fn attach_diagnostic_probe(&mut self, path: &Path, offset: u64) -> Result<()> {
        stopped_attachment_admission(self.mutation_stopped(), "diagnostic")?;
        self.admit_diagnostic()?;
        // A multi session links the self-probe: uprobe-multi attach is not
        // gated by perf_event_paranoid, so doctor needs no CAP_SYS_ADMIN
        // where the host proves link_create. Coverage is irrelevant (this
        // attaches and detaches without measuring delivery), so only the
        // host verdict gates the session, never the pid-filter probe. A
        // refused link falls back to the perf single: today's behavior on
        // a host that proves link_create but refuses a pid-filtered link.
        let multi = if self.backend == AttachBackend::Multi {
            multi_prog_fd(&mut self.ebpf, "p11_entry")
                .and_then(|prog_fd| {
                    attach_group(
                        prog_fd,
                        std::process::id(),
                        path,
                        std::slice::from_ref(&offset),
                        &[1],
                        false,
                    )
                    .map_err(anyhow::Error::from)
                })
                .ok()
        } else {
            None
        };
        let id = match multi {
            Some(fd) => IndividualLinkId::Multi(fd),
            None => {
                let probe: &mut UProbe = self
                    .ebpf
                    .program_mut("p11_entry")
                    .context("diagnostic p11_entry program")?
                    .try_into()?;
                let id = probe.attach(
                    [UProbeAttachPoint {
                        location: UProbeAttachLocation::AbsoluteOffset(offset),
                        cookie: None,
                    }],
                    path,
                    UProbeScope::CallingProcess,
                )?;
                IndividualLinkId::Perf(id)
            }
        };
        self.links.push(RegisteredLink::DiagnosticUProbe {
            program: "p11_entry",
            id,
        });
        Ok(())
    }

    pub(crate) fn events_domain(&self) -> events::EventsDomain {
        self.events_domain.clone()
    }

    /// Admits a diagnostic probe: refused only under a global quarantine.
    pub(super) fn admit_diagnostic(&self) -> Result<()> {
        attachment_admission_for(
            self.detach.quarantine(),
            self.detach.reasons(),
            &ProposedAttachment::Diagnostic,
        )
    }

    /// Task 3 Stage A instance tracking state (hooks, watched files).
    #[allow(dead_code)] // Task 6 native seam (DR-T3A-1); privileged gates today.
    pub(crate) fn instance_tracking(&self) -> &InstanceTracking {
        &self.instance
    }

    /// Readers over the continuity maps.
    #[allow(dead_code)] // Task 6 native seam (DR-T3A-1); privileged gates today.
    pub(crate) fn instance_maps(&self) -> InstanceMaps<'_> {
        InstanceMaps { ebpf: &self.ebpf }
    }

    /// The continuity hooks' run/miss statistics.
    #[allow(dead_code)] // Task 6 native seam (DR-T3A-1); privileged gates today.
    pub(crate) fn instance_hook_stats(&self) -> Result<Vec<(&'static str, HookStats)>> {
        self.instance.hook_stats(&self.ebpf)
    }

    pub(crate) fn lifecycle_tracking_unavailable(&self) -> Option<&str> {
        // A session whose lifecycle hooks do not attach fails to start, so
        // a running one never lacks them.
        None
    }

    pub(crate) fn process_creation_tracking_unavailable(&self) -> Option<&str> {
        None
    }

    /// Shed the transient startup grant once attach is complete; see
    /// [`drop_post_setup_capabilities_for`]. Callers invoke this after
    /// their session starts, before the capture loop. `owned` is true
    /// for `run` (the observer owns the child): owned sessions never
    /// shed (controller ruling 2026-11-08, F1). A shed session's stored
    /// return-probe approval is re-keyed to the post-shed context with
    /// it, so the next attach reuses the approval without forking a
    /// second self-probe.
    pub(crate) fn drop_post_setup_capabilities(&mut self, owned: bool) -> std::io::Result<()> {
        drop_post_setup_capabilities_for(
            self.backend,
            self.dynamic_multi,
            owned,
            self.cleanup_worker.as_ref(),
            &mut self.return_probe_admission,
        )
    }
}
