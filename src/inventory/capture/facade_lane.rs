//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/capture.rs

use super::*;

/// The production lane: the owned facade across its typestates.
pub(crate) struct FacadeLane {
    pub(super) domain: NativeDomainId,
    pub(super) scope_coverage: CaptureScopeCoverage,
    pub(super) backend: LaneBackend,
    pub(super) state: FacadeState,
}

pub(super) enum FacadeState {
    Active(Box<InventoryCapture>),
    Retiring(Box<RetiringCapture>),
    Retired(Box<RetiredCapture>),
    /// Only while a transition is in progress.
    Moving,
}

impl FacadeLane {
    /// Loads and prepares the Inventory object for `scope` with the attach
    /// set's endpoint budget and the default caller-pair limit, on the
    /// backend `selection` resolves to ([`prepare_on_backend`]).
    pub(crate) fn prepare(
        scope: CaptureScope,
        endpoints: crate::capacity::InventoryBudget,
        selection: BackendSelection,
        provider_info: bool,
    ) -> Result<Self> {
        let callers = default_caller_budget(endpoints)?;
        let (capture, backend) = prepare_scoped_on_backend(
            crate::attach::require_multi_capable_host(),
            selection,
            &scope,
            |probe| match probe {
                MultiScopeProbe::General => multi_functional_probe(),
                MultiScopeProbe::PidFilter => crate::attach::kernel_multi_pid_filter(),
            },
            |attempt, backend| {
                InventoryCapture::prepare(attempt, endpoints, callers, backend, provider_info)
            },
        )?;
        Ok(Self {
            domain: capture.domain(),
            scope_coverage: capture.scope_coverage(),
            backend,
            state: FacadeState::Active(Box::new(capture)),
        })
    }

    /// Test-only: programs that reached the verifier in the
    /// active capture's preparation (`None` once the lane leaves
    /// the active state). FULL only, like its caller.
    #[cfg(all(test, not(feature = "stub-object-attributes")))]
    pub(crate) fn loaded_program_count_for_test(&self) -> Option<usize> {
        match &self.state {
            FacadeState::Active(capture) => capture.loaded_program_count_for_test(),
            _ => None,
        }
    }
}

impl NativeIdentity<PidPin> for FacadeLane {
    fn owner_image(&mut self, _: u32) -> Option<BoundImage> {
        None
    }

    fn query_cookie(&mut self, domain: NativeDomainId, pin: &PidPin) -> CookieQuery {
        match &mut self.state {
            FacadeState::Active(capture) => {
                NativeIdentity::query_cookie(capture.as_mut(), domain, pin)
            }
            FacadeState::Retiring(capture) => {
                NativeIdentity::query_cookie(capture.as_mut(), domain, pin)
            }
            FacadeState::Retired(capture) => {
                NativeIdentity::query_cookie(capture.as_mut(), domain, pin)
            }
            FacadeState::Moving => CookieQuery::Unavailable("capture in transition".into()),
        }
    }
}

/// The production acquisition handle: fresh caller-image
/// observations come only from the active capture (retiring or
/// retired lanes refuse), decoded through the one baseline decoder
/// inside `observe_caller_image`.
impl ImageAcquisition for FacadeLane {
    fn acquisition_domain(&self) -> NativeDomainId {
        self.domain
    }

    fn acquire_caller_image(
        &mut self,
        original: &std::sync::Arc<PidPin>,
        window: ReadWindow,
    ) -> Result<crate::attach::capture::CallerImageObservation> {
        self.observe_caller_image(original, window)
    }
}

impl CaptureLane<PidPin> for FacadeLane {
    fn domain(&self) -> NativeDomainId {
        self.domain
    }

    fn image_acquisition(&mut self) -> Option<&mut dyn ImageAcquisition> {
        if matches!(self.state, FacadeState::Active(_)) {
            Some(self)
        } else {
            None
        }
    }

    fn observe_caller_image(
        &mut self,
        original: &std::sync::Arc<PidPin>,
        window: ReadWindow,
    ) -> Result<crate::attach::capture::CallerImageObservation> {
        match &mut self.state {
            FacadeState::Active(capture) => capture.observe_caller_image(original, window),
            _ => Err(anyhow!("caller image observation unavailable")),
        }
    }

    fn query_promotion_baselines(
        &mut self,
        capture_id: crate::inventory_promotion::CaptureId,
        presentation: std::sync::Arc<crate::inventory_present::Presentation>,
        targets: &[crate::attach::selected_detailed::baseline::BaselineTarget],
        window: ReadWindow,
        reserve: &mut dyn FnMut(
            usize,
        ) -> std::result::Result<
            crate::semantics_edge::resources::ResourceLease,
            crate::semantics_edge::resources::SemanticResourceRefusal,
        >,
    ) -> Result<crate::attach::selected_detailed::baseline::PromotionBaselineBatch> {
        match &mut self.state {
            FacadeState::Active(capture) => capture.query_promotion_baselines(
                capture_id,
                presentation,
                targets,
                window,
                reserve,
            ),
            _ => Err(anyhow!("promotion baselines unavailable")),
        }
    }

    fn backend(&self) -> LaneBackend {
        self.backend.clone()
    }

    fn live_links(&self) -> Option<usize> {
        match &self.state {
            FacadeState::Active(capture) => Some(capture.live_links()),
            _ => None,
        }
    }

    fn scope_coverage(&self) -> CaptureScopeCoverage {
        self.scope_coverage
    }

    fn extend(
        &mut self,
        delta: TargetDelta,
        targets: &dyn CaptureTargets,
        window: ExtendWindow,
    ) -> ExtendReceipt {
        match &mut self.state {
            FacadeState::Active(capture) => capture.extend(delta, targets, window),
            _ => ExtendReceipt {
                refused: Some("the capture is stopping".into()),
                deferred: delta,
                ..ExtendReceipt::default()
            },
        }
    }

    fn service_discovery(&mut self, window: ReadWindow) -> DiscoveryBatch {
        match &mut self.state {
            FacadeState::Active(capture) => capture.service_discovery(window),
            FacadeState::Retiring(capture) => capture.service_discovery(window),
            FacadeState::Retired(capture) => capture.service_discovery(window),
            FacadeState::Moving => unreachable!("no read while the capture moves"),
        }
    }

    fn service_info(&mut self, window: ReadWindow) -> InfoBatch {
        match &mut self.state {
            FacadeState::Active(capture) => capture.service_info(window),
            FacadeState::Retiring(capture) => capture.service_info(window),
            FacadeState::Retired(capture) => capture.service_info(window),
            FacadeState::Moving => unreachable!("no read while the capture moves"),
        }
    }

    fn read_witnesses(&mut self, window: ReadWindow) -> WitnessBatch {
        match &mut self.state {
            FacadeState::Active(capture) => capture.read_witnesses(window),
            FacadeState::Retiring(capture) => capture.read_witnesses(window),
            FacadeState::Retired(capture) => capture.read_witnesses(window),
            FacadeState::Moving => unreachable!("no read while the capture moves"),
        }
    }

    fn begin_stop(&mut self) {
        if let FacadeState::Active(_) = self.state {
            let FacadeState::Active(capture) =
                std::mem::replace(&mut self.state, FacadeState::Moving)
            else {
                unreachable!()
            };
            self.state = FacadeState::Retiring(Box::new(capture.begin_stop()));
        }
    }

    fn poll_retirement(&mut self, deadline: Instant) -> Result<bool> {
        match &mut self.state {
            FacadeState::Retired(_) => return Ok(true),
            FacadeState::Active(_) => return Err(anyhow!("retirement polled before stop")),
            FacadeState::Moving => return Err(anyhow!("capture in transition")),
            FacadeState::Retiring(capture) => {
                if !capture.poll_completion(deadline)? {
                    return Ok(false);
                }
            }
        }
        let FacadeState::Retiring(capture) =
            std::mem::replace(&mut self.state, FacadeState::Moving)
        else {
            unreachable!()
        };
        match capture.try_finish(deadline) {
            Ok(retired) => {
                self.state = FacadeState::Retired(Box::new(retired));
                Ok(true)
            }
            Err(back) => {
                self.state = FacadeState::Retiring(back);
                Ok(false)
            }
        }
    }

    fn cleanup(&self) -> Option<CleanupSummary> {
        match &self.state {
            FacadeState::Retired(capture) => Some(capture.cleanup().clone()),
            _ => None,
        }
    }

    fn detach_completed(&self) -> bool {
        match &self.state {
            FacadeState::Retired(_) => true,
            FacadeState::Retiring(capture) => capture.detach_completed(),
            _ => false,
        }
    }

    fn info_teardown(&self) -> InfoTeardown {
        match &self.state {
            FacadeState::Retiring(capture) => capture.info_teardown(),
            _ => InfoTeardown::Proven,
        }
    }
}

/// Process-lifetime retention for the typed process-exit path: the owner
/// is leaked, so no destructor runs and no close or join is attempted.
pub(crate) struct ExitRetention;

impl ExitRetention {
    pub(crate) fn hold<T>(owner: T) {
        std::mem::forget(owner)
    }
}

/// How the run's end released the stopped native owner.
#[derive(Clone, Copy)]
pub(crate) enum ExitRelease {
    #[cfg_attr(not(test), allow(dead_code))] // Production reclaims once disposal proves a close.
    Reclaimed,
    RetainedForExit,
}

/// Singles detach estimate, ms per link: rounded from the 83 ms/link
/// measured detaching 4683 per-offset links in 391 s on a loaded 7.0
/// host (one close per link). The top of the measured range (18 ms on
/// 5.15, 32-35 ms idle on 6.12/7.x), so the line reads as an upper
/// bound: a fast host finishes well under the estimate. Separate from
/// the cleanup worker's 50 ms/link stop estimate, whose per-second
/// progress lines correct it live; this line stands alone.
pub(super) const DETACH_ESTIMATE_MS_PER_LINK: u64 = 80;

/// A remaining duration in plain English: seconds below a minute and
/// a half, minutes below an hour and a half, hours past that.
pub(super) fn detach_duration_text(seconds: u64) -> String {
    if seconds < 90 {
        let plural = if seconds == 1 { "" } else { "s" };
        return format!("about {seconds} second{plural}");
    }
    let minutes = seconds.saturating_add(30) / 60;
    if minutes < 90 {
        // No singular: minutes == 1 needs seconds in 30..=89, which
        // always takes the seconds branch above, so the smallest
        // minute render is "about 2 minutes" (90 s).
        return format!("about {minutes} minutes");
    }
    let hours = minutes.saturating_add(30) / 60;
    // No singular, likewise: hours == 1 needs minutes in 30..=89,
    // which always takes the minutes branch.
    format!("about {hours} hours")
}

/// The run's end after the stop (R-C51-4): `write` attempts final outputs
/// (stream end, `-o`, stdout) first; then `outputs_attempted` enters
/// the detach phase and reports whether a stop was already counted;
/// only then does an unsettled retirement reach `release`, between
/// two progress lines. A further stop exits the userspace wait at
/// once — but only once a stop was already counted, so the first
/// signal of a duration-ended run keeps the report's own exit code.
/// The kernel still releases the remaining probes on process exit,
/// which may take as long as the detach. A reclaimed owner keeps
/// the blocking detach; a retained one stays alive without the closing
/// progress line. An unsettled Singles detach names its estimated
/// remaining wait as an upper bound; Multi carries no estimate for
/// lack of a measured per-link rate. The hint matches the count:
/// `again` after a counted stop, `twice` after a `--duration` end.
pub(crate) fn finish_native<L, T>(
    stopped: Option<Stopped<L>>,
    write: impl FnOnce(Option<&LaneSummary>) -> T,
    outputs_attempted: &dyn Fn() -> bool,
    progress: &mut dyn FnMut(String),
    release: impl FnOnce(Stopped<L>) -> ExitRelease,
) -> T {
    let result = write(stopped.as_ref().map(|stopped| &stopped.summary));
    let stop_seen = outputs_attempted();
    if let Some(stopped) = stopped
        && let Retirement::Unsettled(_) = stopped.summary.retirement
    {
        // Singles closes one link per endpoint with no progress after
        // this line, so it carries the wait estimate as an upper
        // bound: 80 ms/link is the top of the measured range, and the
        // count covers every attached endpoint while the pre-output
        // wait already closed some. Multi carries no estimate for lack
        // of a measured rate. Neither tail promises a prompt return:
        // a further stop ends the userspace wait at once once one was
        // counted, and the kernel still releases the remaining probes
        // on process exit.
        let presses = if stop_seen { "again" } else { "twice" };
        let (estimate, hint) = match stopped.summary.backend.backend {
            AttachBackend::Singles => {
                let ms =
                    (stopped.summary.attached as u64).saturating_mul(DETACH_ESTIMATE_MS_PER_LINK);
                (
                    format!(
                        ", up to {} remaining",
                        detach_duration_text(ms.div_ceil(1000))
                    ),
                    format!(
                        "press Ctrl-C {presses} to stop waiting; \
                         the kernel may still take this long to release the probes"
                    ),
                )
            }
            AttachBackend::Multi => (
                String::new(),
                format!(
                    "press Ctrl-C {presses} to stop waiting; \
                     the kernel releases the remaining probes on exit"
                ),
            ),
        };
        progress(format!(
            "p11scope: output attempts finished; detaching the remaining native probes of {} \
             endpoints{estimate} ({hint})",
            stopped.summary.attached
        ));
        if matches!(release(stopped), ExitRelease::Reclaimed) {
            progress("p11scope: native probes detached".into());
        }
    }
    result
}
