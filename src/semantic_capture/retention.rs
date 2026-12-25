//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Which pin-less images are held for their imminent binding, and for how long.

use super::*;
use crate::process::{At, There, there_at};

owned_state! {
    pub(super) struct Retention {
        /// Lane-attach cutover on the boot clock, read at H0 construction
        /// (production constructs H0 right after the session attaches). `None`
        /// (unreadable clock) disables retention: every pin-less drain sheds
        /// immediately.
        attach_boot_ns: Option<u64>,
        /// Pin-less images held for the imminent binding: first-drain
        /// monotonic ns per image, for registration backdating, plus the
        /// capture-clock retention instant for the horizon. Membership only;
        /// the records wait in `awaiting`/router-pending under the existing
        /// pending budget. Entries leave when their records are gone and no
        /// binding holds that exact image, or when the retention horizon
        /// expires them; a joined image keeps its drain stamp for conversion.
        /// At most one entry per pending or bound image.
        retained: BTreeMap<(u64, u64), (u64, Instant)>,
    }
}

impl Retention {
    pub(super) fn new(attach_boot_ns: Option<u64>) -> Self {
        Self {
            attach_boot_ns,
            retained: BTreeMap::new(),
        }
    }

    /// Hold one drained pin-less image iff its task provably started
    /// after the lane attached ([`There::BornLater`] than the cutover). A pid
    /// reused between the BPF record and this read observes another
    /// task's start, but the later join still requires the full image
    /// (cookie plus exec) to match the bound scan proof, and cookies are
    /// never reused, so a wrongly held image never joins: it waits under
    /// the pending budget until stop. Unreadable or older tasks return
    /// false and shed exactly as before.
    pub(super) fn hold(&mut self, now: Instant, pid: u32, image: ImageIdentity) -> bool {
        let Some(attach) = self.attach_boot_ns else {
            return false;
        };
        let Ok(start) = process_start_time(pid) else {
            return false;
        };
        if there_at(start, At::Own(attach)) != There::BornLater {
            return false;
        }
        self.retained
            .entry((image.task_cookie, image.exec_id))
            .or_insert_with(|| (now_ns(), now));
        true
    }

    /// First-drain stamp of a retained image (monotonic ns).
    pub(super) fn drained_ns(&self, image: ImageIdentity) -> Option<u64> {
        self.retained
            .get(&(image.task_cookie, image.exec_id))
            .map(|(ns, _)| *ns)
    }

    /// Whether the image is held and still inside its horizon.
    pub(super) fn held_within_horizon(&self, image: ImageIdentity, now: Instant) -> bool {
        self.retained
            .get(&(image.task_cookie, image.exec_id))
            .is_some_and(|(_, at)| {
                now.checked_duration_since(*at)
                    .is_none_or(|age| age <= RETAINED_IMAGE_HORIZON)
            })
    }

    /// Held images past the horizon that no binding holds exactly.
    pub(super) fn over_horizon(
        &self,
        now: Instant,
        bound: impl Fn(u64, u64) -> bool,
    ) -> Vec<ImageIdentity> {
        self.retained
            .iter()
            .filter(|((cookie, exec), (_, at))| {
                now.checked_duration_since(*at)
                    .is_some_and(|age| age > RETAINED_IMAGE_HORIZON)
                    && !bound(*cookie, *exec)
            })
            .map(|((cookie, exec), _)| ImageIdentity {
                task_cookie: *cookie,
                exec_id: *exec,
            })
            .collect()
    }

    pub(super) fn keep_only(&mut self, keep: impl Fn(&(u64, u64)) -> bool) {
        self.retained.retain(|key, _| keep(key));
    }

    pub(super) fn forget(&mut self, image: ImageIdentity) {
        self.retained.remove(&(image.task_cookie, image.exec_id));
    }

    pub(super) fn clear(&mut self) {
        self.retained.clear();
    }
}
