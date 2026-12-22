//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/instances.rs

use super::*;

owned_state! {
    /// Retired process images.
    pub(crate) struct RetirementState {
        retired: BTreeSet<ImageKey>,
        /// Evicted image refusals and terminal task death remain permanent in
        /// this native domain. Ordinary fault eras never clear this ledger.
        retirement: RetirementLedger,
    }
}

impl RetirementState {
    pub(crate) fn new() -> Self {
        Self {
            retired: BTreeSet::new(),
            retirement: RetirementLedger::new(),
        }
    }

    /// Retired images still named one by one.
    pub(super) fn named(&self) -> usize {
        self.retired.len()
    }
}

const COOKIE_LIMIT: usize = p11scope_ebpf_common::IMAGE_IDENTITY_TICKET_LIMIT as usize;

/// Permanent negative metadata, bounded by the owning native domain's lifetime
/// tickets: 2 MiB exec watermarks plus two 32 KiB bitsets. Exec0 is valid.
pub(super) struct RetirementLedger {
    pub(super) through: Box<[u64]>,
    pub(super) valid: Box<[u64]>,
    pub(super) dead: Box<[u64]>,
}

impl RetirementLedger {
    pub(super) fn new() -> Self {
        Self {
            through: vec![0; COOKIE_LIMIT].into_boxed_slice(),
            valid: vec![0; COOKIE_LIMIT / 64].into_boxed_slice(),
            dead: vec![0; COOKIE_LIMIT / 64].into_boxed_slice(),
        }
    }

    pub(super) fn index(cookie: u64) -> Option<usize> {
        if cookie == 0 || cookie > p11scope_ebpf_common::IMAGE_IDENTITY_TICKET_LIMIT {
            None
        } else {
            Some(cookie as usize - 1)
        }
    }

    pub(super) fn retire_image(&mut self, image: ImageKey) {
        if let Some(index) = Self::index(image.cookie) {
            self.through[index] = self.through[index].max(image.exec);
            self.valid[index / 64] |= 1 << (index % 64);
        }
    }

    pub(super) fn retire_task(&mut self, cookie: u64) {
        if let Some(index) = Self::index(cookie) {
            self.dead[index / 64] |= 1 << (index % 64);
        }
    }

    pub(super) fn retired(&self, image: ImageKey) -> bool {
        let Some(index) = Self::index(image.cookie) else {
            return true;
        };
        let bit = 1 << (index % 64);
        self.dead[index / 64] & bit != 0
            || self.valid[index / 64] & bit != 0 && image.exec <= self.through[index]
    }
}

impl InstanceRouter {
    pub(crate) fn refuse_image_pending(
        &mut self,
        domain: NativeDomainId,
        image: ImageIdentity,
        reason: UnknownReason,
    ) -> Vec<(u64, Route)> {
        if domain != self.domain {
            return Vec::new();
        }
        self.fail_pending(|call| call.facts.image == image, reason)
    }

    /// No scalar production adapter can declare task death. The private
    /// proof retains the exact original pin whose pidfd became READY.
    pub(crate) fn retire_task(
        &mut self,
        proof: crate::semantic_capture::TerminalTaskProof,
    ) -> Option<Vec<(u64, Route)>> {
        if proof.domain() != self.domain || RetirementLedger::index(proof.cookie()).is_none() {
            return None;
        }
        Some(self.retire_task_cookie(proof.cookie()))
    }

    pub(super) fn image_retired(&self, image: ImageKey) -> bool {
        self.retiring.retired.contains(&image) || self.retiring.retirement.retired(image)
    }

    /// Whether this image is retired (task death or exec rebind). The
    /// capture's admission requeue skips retired images: no scan can
    /// admit them, so queueing would only waste scan slots.
    pub(crate) fn is_image_retired(&self, image: ImageIdentity) -> bool {
        self.image_retired(ImageKey::from(image))
    }

    /// Ends this image only. Eviction compresses its refusal into permanent
    /// per-cookie metadata, without retiring a surviving task or successor.
    /// Only admitted keys' pending calls shed as retired: a key no scan
    /// ever observed keeps its calls pending until a later counted refusal
    /// (expiry), instead of shedding on a retirement for an admission it
    /// never had. The retirement still marks, so late observations and
    /// newcomers refuse as before.
    pub(crate) fn retire_image(&mut self, image: ImageIdentity) -> Vec<(u64, Route)> {
        if RetirementLedger::index(image.task_cookie).is_none() {
            return Vec::new();
        }
        let key = ImageKey::from(image);
        // Snapshot the image's admitted files BEFORE dropping: the shed
        // below runs after the drop, when the predicate could no longer
        // tell an admitted key from a never-observed one.
        #[cfg(test)]
        self.meter_router_visits(
            self.observations
                .files_between(key, u32::MIN, u32::MAX)
                .count(),
        );
        let admitted: BTreeSet<u32> = self
            .observations
            .files_between(key, u32::MIN, u32::MAX)
            .collect();
        self.retire_image_state(key);
        self.fail_pending(
            |call| {
                call.facts.image == image
                    && stamp_file(&call.facts).is_some_and(|file| admitted.contains(&file))
            },
            UnknownReason::Retired,
        )
    }

    /// Marks one image retired and drops its router state (observations,
    /// absence flags, admission and birth bookkeeping) without shedding
    /// its pending calls. Both retirement paths share this; each sheds
    /// only admitted keys' pending afterwards (see [`Self::retire_image`]).
    fn retire_image_state(&mut self, key: ImageKey) {
        if self.limits.retired_cookies == 0 {
            self.retiring.retirement.retire_image(key);
        } else {
            if let Some((evicted, count)) = evict_for_insert(
                &mut self.retiring.retired,
                &key,
                self.limits.retired_cookies,
            ) {
                self.counts.retired_evicted(count);
                self.retiring.retirement.retire_image(evicted);
            }
            self.retiring.retired.insert(key);
        }
        // Exactly this owner's keys, without walking other owners' rows.
        let files: Vec<u32> = self
            .observations
            .files_between(key, u32::MIN, u32::MAX)
            .collect();
        #[cfg(test)]
        self.meter_router_visits(files.len());
        for file in files {
            self.observations.drop_key(&(key, file));
        }
        let _dropped = self.retries.image_retired(key);
        // The retry and re-offer walks count themselves (their tables
        // meter every yielded row); the bump covers the rest.
        #[cfg(test)]
        self.meter_router_visits(_dropped);
    }

    /// The task's process ended, so no scan can resolve its pending calls
    /// any more: those of admitted keys refuse as retired. What earlier
    /// scans proved stays, and later records still join it by their stamps.
    pub(crate) fn end_task_scans(&mut self, cookie: u64) -> Vec<(u64, Route)> {
        #[cfg(test)]
        self.meter_router_visits(self.observations.key_count());
        let admitted: BTreeSet<(ImageKey, u32)> = self
            .observations
            .keys()
            .filter(|(owner, _)| owner.cookie == cookie)
            .copied()
            .collect();
        self.fail_pending(
            |call| {
                stamp_file(&call.facts)
                    .is_some_and(|file| admitted.contains(&(call.facts.image.into(), file)))
            },
            UnknownReason::Retired,
        )
    }

    #[cfg(test)]
    pub(crate) fn retire_process(&mut self, cookie: u64) -> Vec<(u64, Route)> {
        self.retire_task_cookie(cookie)
    }

    // Accessible in production only through the adapter's sealed
    // original-pidfd terminal proof; tests exercise the same retirement body.
    // Only admitted keys' pending calls shed as retired (see
    // [`Self::retire_image`]); never-observed keys stay pending for a
    // later counted refusal. Resolution order is unchanged (exec 0 first).
    fn retire_task_cookie(&mut self, cookie: u64) -> Vec<(u64, Route)> {
        if RetirementLedger::index(cookie).is_none() {
            return Vec::new();
        }
        self.retiring.retirement.retire_task(cookie);
        // Snapshot the task's admitted keys BEFORE dropping: the sheds
        // below run after the drop, when the predicate could no longer
        // tell an admitted key from a never-observed one.
        #[cfg(test)]
        self.meter_router_visits(self.observations.key_count());
        let admitted: BTreeSet<(ImageKey, u32)> = self
            .observations
            .keys()
            .filter(|(owner, _)| owner.cookie == cookie)
            .copied()
            .collect();
        let admitted_key = |image: &ImageIdentity, file: Option<u32>| {
            file.is_some_and(|file| admitted.contains(&(ImageKey::from(*image), file)))
        };
        self.retire_image_state(ImageKey::from(ImageIdentity {
            task_cookie: cookie,
            exec_id: 0,
        }));
        let mut resolved = self.fail_pending(
            |call| {
                call.facts.image.task_cookie == cookie
                    && call.facts.image.exec_id == 0
                    && admitted_key(&call.facts.image, stamp_file(&call.facts))
            },
            UnknownReason::Retired,
        );
        #[cfg(test)]
        self.meter_router_visits(self.observations.key_count());
        let keys: Vec<_> = self
            .observations
            .keys()
            .filter(|(owner, _)| owner.cookie == cookie)
            .copied()
            .collect();
        for key in keys {
            self.observations.drop_key(&key);
        }
        // The sibling sweeps below: one hoisted bump over the plain
        // sets; the retry and re-offer tables meter their own sweeps.
        #[cfg(test)]
        self.meter_router_visits(self.retries.plain_rows());
        self.retries.task_retired(cookie);
        resolved.extend(self.fail_pending(
            |call| {
                call.facts.image.task_cookie == cookie
                    && admitted_key(&call.facts.image, stamp_file(&call.facts))
            },
            UnknownReason::Retired,
        ));
        resolved
    }
}
