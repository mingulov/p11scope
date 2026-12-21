//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/instances.rs

use super::*;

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
        self.retired.contains(&image) || self.retirement.retired(image)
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
            self.observed
                .range((key, u32::MIN)..=(key, u32::MAX))
                .count(),
        );
        let admitted: BTreeSet<u32> = self
            .observed
            .range((key, u32::MIN)..=(key, u32::MAX))
            .map(|((_, file), _)| *file)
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
        self.rearm_opened.remove(&key);
        if self.limits.retired_cookies == 0 {
            self.retirement.retire_image(key);
        } else {
            if let Some(evicted) = evict_for_insert(
                &mut self.retired,
                &key,
                self.limits.retired_cookies,
                &mut self.counters.retired_evictions,
            ) {
                self.retirement.retire_image(evicted);
            }
            self.retired.insert(key);
        }
        // Range-collect one owner's keys per table, then drop
        // exactly those: the same entries the whole-map sweeps
        // removed, without walking other owners' rows.
        let owned = (key, u32::MIN)..=(key, u32::MAX);
        #[cfg(test)]
        self.meter_router_visits(self.observed.range(owned.clone()).count());
        let keys: Vec<_> = self
            .observed
            .range(owned.clone())
            .map(|(key, _)| *key)
            .collect();
        for key in keys {
            if let Some(list) = self.observed.remove(&key) {
                self.ranges -= list.iter().map(|o| o.ranges.len()).sum::<usize>();
            }
        }
        // Six sibling drops below: one hoisted bump over the
        // dropped rows only.
        let absent: Vec<_> = self.absent.range(owned.clone()).copied().collect();
        let pending: Vec<_> = self
            .admitted_pending
            .range(owned.clone())
            .copied()
            .collect();
        let minted: Vec<_> = self.admitted_minted.range(owned.clone()).copied().collect();
        let retries: Vec<_> = self
            .birth_retry
            .range(owned.clone())
            .map(|(key, _)| *key)
            .collect();
        let reoffers: Vec<_> = self
            .birth_reoffers
            .range(owned.clone())
            .map(|(key, _)| *key)
            .collect();
        let cooldowns: Vec<_> = self
            .birth_reoffer_cooldown
            .range(owned.clone())
            .copied()
            .collect();
        // The retry and re-offer walks above count themselves (their
        // tables meter every yielded row); the bump covers the rest.
        #[cfg(test)]
        self.meter_router_visits(
            absent
                .len()
                .saturating_add(pending.len())
                .saturating_add(minted.len())
                .saturating_add(cooldowns.len()),
        );
        for key in absent {
            self.absent.remove(&key);
        }
        for key in pending {
            self.admitted_pending.remove(&key);
        }
        for key in minted {
            self.admitted_minted.remove(&key);
        }
        for key in retries {
            self.birth_retry.remove(&key);
        }
        for key in reoffers {
            self.drop_reoffer(&key);
        }
        for key in cooldowns {
            self.birth_reoffer_cooldown.remove(&key);
        }
        self.debug_check_absent_subset();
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
        self.retirement.retire_task(cookie);
        // Snapshot the task's admitted keys BEFORE dropping: the sheds
        // below run after the drop, when the predicate could no longer
        // tell an admitted key from a never-observed one.
        #[cfg(test)]
        self.meter_router_visits(self.observed.len());
        let admitted: BTreeSet<(ImageKey, u32)> = self
            .observed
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
        self.meter_router_visits(self.observed.len());
        let keys: Vec<_> = self
            .observed
            .keys()
            .filter(|(owner, _)| owner.cookie == cookie)
            .copied()
            .collect();
        for key in keys {
            if let Some(list) = self.observed.remove(&key) {
                self.ranges -= list.iter().map(|o| o.ranges.len()).sum::<usize>();
            }
        }
        // Six sibling sweeps below: one hoisted bump over the plain
        // sets; the retry and re-offer tables meter their own sweeps.
        #[cfg(test)]
        self.meter_router_visits(
            self.absent
                .len()
                .saturating_add(self.admitted_pending.len())
                .saturating_add(self.admitted_minted.len())
                .saturating_add(self.birth_reoffer_cooldown.len()),
        );
        self.absent.retain(|(owner, _)| owner.cookie != cookie);
        self.admitted_pending
            .retain(|(owner, _)| owner.cookie != cookie);
        self.admitted_minted
            .retain(|(owner, _)| owner.cookie != cookie);
        self.birth_retry
            .retain(|(owner, _), _| owner.cookie != cookie);
        self.birth_reoffers
            .retain(|(owner, _), _| owner.cookie != cookie);
        self.reoffer_expiry
            .retain(|(_, owner, _), _| owner.cookie != cookie);
        self.birth_reoffer_cooldown
            .retain(|(owner, _)| owner.cookie != cookie);
        resolved.extend(self.fail_pending(
            |call| {
                call.facts.image.task_cookie == cookie
                    && admitted_key(&call.facts.image, stamp_file(&call.facts))
            },
            UnknownReason::Retired,
        ));
        self.debug_check_absent_subset();
        resolved
    }
}
