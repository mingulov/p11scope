//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov

//! The read of one native owner before the final membership sample, the
//! same for an activation and a refresh. It opens and closes its own scan
//! window and image guard; on a refusal the caller gives up the owner and
//! the lease, in its own way.

use super::*;

/// The words of each refusal, as the user reads them.
pub(super) struct Refusals {
    observation: &'static str,
    lease: &'static str,
    window: &'static str,
    checkpoint: &'static str,
    scan: &'static str,
    scan_finish: &'static str,
    window_finish: &'static str,
    reconciliation: &'static str,
    preflight: &'static str,
}

pub(super) const ACTIVATION_REFUSALS: Refusals = Refusals {
    observation: "fresh image observation unavailable",
    lease: "staged scan lease unavailable",
    window: "staged scan window unavailable",
    checkpoint: "staged scan checkpoint unavailable",
    scan: "staged owner scan failed",
    scan_finish: "staged scan finish failed",
    window_finish: "staged scan window finish failed",
    reconciliation: "staged reconciliation preparation failed",
    preflight: "staged reconciliation preflight failed",
};

pub(super) const REFRESH_REFUSALS: Refusals = Refusals {
    observation: "scoped owner refresh observation unavailable",
    lease: "scoped owner refresh lease unavailable",
    window: "scoped owner refresh window unavailable",
    checkpoint: "scoped owner refresh checkpoint unavailable",
    scan: "scoped owner refresh scan failed",
    scan_finish: "scoped owner refresh scan finish failed",
    window_finish: "scoped owner refresh window finish failed",
    reconciliation: "scoped owner refresh preparation failed",
    preflight: "scoped owner refresh preflight failed",
};

/// What a read left: the evidence for the commit.
pub(super) struct ScannedOwner {
    pub(super) observation: CallerImageObservation,
    pub(super) lease: ScanLease,
    pub(super) preflighted: PreflightedReconciliation,
}

/// Why a read stopped, and the lease the caller still has to release.
pub(super) struct Refused {
    pub(super) lease: Option<ScanLease>,
    pub(super) reason: String,
}

fn refusal(words: &str, error: impl std::fmt::Display) -> String {
    format!("{words}: {error:#}")
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    pub(super) fn scan_scoped_owner(
        &mut self,
        owner: ProcessViewId,
        original: &Arc<PidPin>,
        acquisition: &mut dyn ImageAcquisition,
        words: &Refusals,
    ) -> Result<ScannedOwner, Refused> {
        // One bounded single-row window for the stored observation;
        // the pass deadline bounds the whole commit around it.
        let window = ReadWindow::new(1, crate::clock::now() + Duration::from_secs(5))
            .expect("one-row observation window");
        let observation = acquisition
            .acquire_caller_image(original, window)
            .map_err(|error| Refused {
                lease: None,
                reason: refusal(words.observation, error),
            })?;
        let mut guard = FreshImageGuard::new(acquisition, &self.binder, window);
        let scanned = match self.engine.acquire_inventory_scan(owner) {
            Ok(lease) => {
                let window_id = self.native_owners.next_window;
                self.native_owners.next_window = window_id.saturating_add(1);
                match scan_under_lease(&mut self.engine, window_id, &lease, &mut guard, words) {
                    Ok(preflighted) => Ok(ScannedOwner {
                        observation,
                        lease,
                        preflighted,
                    }),
                    Err(reason) => Err(Refused {
                        lease: Some(lease),
                        reason,
                    }),
                }
            }
            Err(error) => Err(Refused {
                lease: None,
                reason: refusal(words.lease, error),
            }),
        };
        guard.release();
        scanned
    }
}

/// Scan and prepare under an I4a window that is closed again on every
/// path. The window limits cap the scan's work. No separate deadline
/// rides here (u64::MAX): the pass deadline bounds the whole commit from
/// outside, and the collection control's deadline has no reader on this
/// path yet.
fn scan_under_lease(
    engine: &mut Engine,
    window_id: u64,
    lease: &ScanLease,
    guard: &mut dyn ImageGuard,
    words: &Refusals,
) -> Result<PreflightedReconciliation, String> {
    let window = engine
        .budget
        .begin_window(WindowId::new(window_id), u64::MAX)
        .map_err(|error| refusal(words.window, error))?;
    let checkpoint = match engine.budget.checkpoint(window.clone()) {
        Ok(checkpoint) => checkpoint,
        Err(error) => {
            let _ = engine.budget.finish_window(window);
            return Err(refusal(words.checkpoint, error));
        }
    };
    let receipt = match engine.scan_inventory_owner(lease, guard) {
        Ok(receipt) => receipt,
        Err(error) => {
            let _ = engine.budget.finish_scan(checkpoint);
            let _ = engine.budget.finish_window(window);
            return Err(refusal(words.scan, error));
        }
    };
    if let Err(error) = engine.budget.finish_scan(checkpoint) {
        let _ = engine.budget.finish_window(window);
        return Err(refusal(words.scan_finish, error));
    }
    engine
        .budget
        .finish_window(window)
        .map_err(|error| refusal(words.window_finish, error))?;
    let prepared = engine
        .prepare_inventory_reconciliation(receipt, guard)
        .map_err(|error| refusal(words.reconciliation, error))?;
    // Pin preflight seals the prepared reconciliation before the final
    // membership sample: the commit-time apply trusts this evidence and
    // performs no provider I/O.
    Engine::preflight_scoped_reconciliation(prepared)
        .map_err(|error| refusal(words.preflight, error))
}
