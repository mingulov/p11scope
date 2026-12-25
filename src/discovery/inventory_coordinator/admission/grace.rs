//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator/admission.rs
//!
//! The late-binding grace: an image refused because its calls came before
//! its binding is accepted again when the exact image binds soon after.

use super::*;

/// Passes a refused image stays eligible to be accepted by binding. The
/// grace is counted in passes, the unit of the pass-gated bind it waits
/// for, never in finalize batches: batch cadence follows call traffic and
/// runs opposite to bind latency on a busy host. Three covers the pass in
/// flight at the refusal (which may have listed processes before the caller
/// existed), the pass that sees and applies its edge, and the bind at the
/// next Binding with room for one temporary custody refusal. Images that
/// never bind stay refused.
pub(super) const LATE_BIND_PASSES: u64 = 3;

fn key(domain: NativeDomainId, image: (u64, u64)) -> (DomainCookie, u64) {
    (DomainCookie::new(domain, image.0), image.1)
}

impl Admission {
    /// An image was refused for calls before its binding. Past the bound a
    /// new image simply never gets the grace.
    fn refused_before_binding(&mut self, domain: NativeDomainId, image: (u64, u64), pass: u64) {
        if self.grace.len() < MAX_PENDING {
            self.grace.insert(key(domain, image), pass);
        }
    }

    /// The exact image was bound or admitted: whether that came in time.
    /// An entry that outlived the sweep still judges its own age.
    fn bound_in_grace(&mut self, domain: NativeDomainId, image: (u64, u64), pass: u64) -> bool {
        let key = key(domain, image);
        let timely = self
            .grace
            .get(&key)
            .is_some_and(|first| pass.saturating_sub(*first) < LATE_BIND_PASSES);
        if timely {
            self.grace.remove(&key);
        }
        timely
    }
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Advance the pass clock by one. Every place that completes a pass
    /// comes through here, so none can forget to expire the grace.
    pub(in super::super) fn advance_pass_clock(&mut self) {
        // A bound process that stays quiet brings no batch to accept it with:
        // the grace must not run out on it.
        let last = self.scan_pass.number();
        self.accept_bound(|_, first| last.saturating_sub(first) + 1 >= LATE_BIND_PASSES);
        let pass = self.scan_pass.advance();
        self.admission
            .grace
            .retain(|_, first| pass.saturating_sub(*first) < LATE_BIND_PASSES);
    }

    /// Images just refused in the Joint journal because their calls came
    /// before any binding: each may still bind within the grace.
    pub(in super::super) fn await_late_binding(
        &mut self,
        domain: NativeDomainId,
        images: Vec<(u64, u64)>,
    ) {
        for image in images {
            self.admission
                .refused_before_binding(domain, image, self.scan_pass.number());
        }
    }

    /// Accept one refused image at its binding or admission. Every accept
    /// path calls this, so a quiet pass between the bind and the next
    /// finalize batch cannot expire a timely bind. The image must match in
    /// cookie and exec: a process keeps its ticket across exec, and another
    /// exec must never clear this refusal.
    pub(in super::super) fn accept_late_binding(
        &mut self,
        domain: NativeDomainId,
        image: ImageIdentity,
    ) {
        let key = (image.task_cookie, image.exec_id);
        if self
            .admission
            .bound_in_grace(domain, key, self.scan_pass.number())
        {
            self.joint_capture.adapter_mut().untaint_shed_image(key);
        }
    }

    /// Whether a call lost by this process leaves every key history whole: the
    /// process is known, and the journal never began a history of it. What it
    /// loses is its own, and its history begins behind the loss.
    pub(in super::super) fn lost_before_its_history(
        &self,
        domain: NativeDomainId,
        image: ImageIdentity,
    ) -> bool {
        image.task_cookie != 0
            && self
                .semantic_bindings
                .find_by_image(domain, image)
                .is_some()
            && !self
                .joint_capture
                .adapter()
                .has_history_of(image.task_cookie)
    }

    /// A bound process that lost a call before its history began was refused
    /// for the records of that quantum. They are read by now: from here on
    /// its history may begin.
    pub(in super::super) fn accept_bound_after_loss(&mut self, domain: NativeDomainId) {
        self.accept_bound(|of, _| of == domain);
    }

    /// Accept the refused images `due` picks, by domain and pass of the
    /// refusal, as far as they are bound.
    fn accept_bound(&mut self, due: impl Fn(NativeDomainId, u64) -> bool) {
        let bound: Vec<(NativeDomainId, ImageIdentity)> = self
            .admission
            .grace
            .iter()
            .filter(|((cookie, _), first)| due(cookie.domain(), **first))
            .map(|((cookie, exec_id), _)| {
                let image = ImageIdentity {
                    task_cookie: cookie.ticket(),
                    exec_id: *exec_id,
                };
                (cookie.domain(), image)
            })
            .filter(|(domain, image)| {
                self.semantic_bindings
                    .find_by_image(*domain, *image)
                    .is_some()
            })
            .collect();
        for (domain, image) in bound {
            self.accept_late_binding(domain, image);
        }
    }

    /// The domain's lane ended: its images can no longer bind.
    pub(in super::super) fn forget_late_bindings(&mut self, domain: NativeDomainId) {
        self.admission
            .grace
            .retain(|(cookie, _), _| cookie.domain() != domain);
    }
}
