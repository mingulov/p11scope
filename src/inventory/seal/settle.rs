//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/seal.rs
//!
//! When the deferred scan seal opens: how long a provider set must hold.

use super::*;
use std::collections::BTreeSet;
use std::time::{Duration, Instant};

/// Deferred scan seal settle: seat after this many consecutive identical
/// scan-mint peeks. A pre-existing provider lets the first mint succeed
/// while the application's provider is still arriving (demo4
/// firefox-first: the browser's provider lands ~11s after observer
/// start); seating at once would exclude it forever. Engineering
/// constant with the measurement pinned by the settle tests;
/// genuinely-late providers (past the horizon) still miss and need
/// a re-seat follow-up.
pub(crate) const SCAN_SEAL_STABLE_PEEKS: u32 = 8;
/// Bounded settle horizon: seat over the current set after this many
/// waiting passes no matter what, so a perpetually-changing provider
/// set degrades to seating anyway instead of never seating.
pub(crate) const SCAN_SEAL_MAX_SETTLE_PASSES: u32 = 40;

/// Deferred scan seal settle, per provider (owner 2026-12-05): the seal
/// opens once ANY complete provider has stayed in the scan mint for
/// `SCAN_SEAL_STABLE_PEEKS` consecutive peeks. Unrelated providers that
/// come and go on a busy host (short-lived tools, test fixtures) never
/// reset a provider that stayed: before this rule every arrival or
/// departure anywhere restarted one whole-set run, so a desktop with
/// steady churn never seated within a 3-minute run.
///
/// Admission (controller ruling 2026-12-05, the interim before
/// per-provider admission): the start mints over ONLY the providers
/// that stayed the whole window. Providers already present but younger
/// when the seal opened (the DEMO-4 shape: the application's provider
/// arrived during the wait) are waited for until they stay the window
/// too or leave; providers that arrive after the seal opened are not
/// admitted and are disclosed as pending. A short-lived copy is
/// therefore never pinned, so its deletion cannot fail the start. The
/// whole-set run stays as a floor (an unchanged set, even an empty one,
/// seats exactly as before), and the bounded horizon still seats a set
/// that never holds (over the stayed providers, or every provider when
/// none stayed).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct ScanSealSettle {
    /// Consecutive peeks each provider of the last peek has been present.
    pub(in crate::inventory) streaks: std::collections::BTreeMap<ScanSealProvider, u32>,
    /// The last peeked set (`None` until the first successful peek); a
    /// failed peek keeps it, so a change across the failure still counts.
    pub(in crate::inventory) last: Option<BTreeSet<ScanSealProvider>>,
    /// Consecutive identical peeks of the whole set (the floor rule).
    pub(in crate::inventory) same_runs: u32,
    /// Passes the gate held the start back.
    pub(in crate::inventory) waited: u32,
    /// The set changed at least once (the settle gap names the wait only
    /// when it did).
    pub(in crate::inventory) changed: bool,
    /// Providers present but not yet stayed when the seal opened (the
    /// first peek where a provider stayed): waited for until each stays
    /// the window or leaves. `None` until the seal opens.
    pub(in crate::inventory) settling: Option<BTreeSet<ScanSealProvider>>,
    /// The display path of each provider in the last successful peek.
    pub(in crate::inventory) paths: std::collections::BTreeMap<ScanSealProvider, String>,
    /// The providers the last start decision admitted: the stayed set,
    /// or for an unrestricted start the whole peeked set it minted over.
    /// `None` before a start or after a failed peek (the minted set is
    /// unknown, so nothing is named pending).
    pub(in crate::inventory) admitted: Option<BTreeSet<ScanSealProvider>>,
    /// Providers already disclosed as pending (each once per run),
    /// at most [`SCAN_SEAL_PENDING_NAMED_MAX`].
    pub(in crate::inventory) pending_noted: BTreeSet<ScanSealProvider>,
    /// Pass sightings of unadmitted providers past the named cap: each
    /// is counted, never named (bounded state under heavy churn).
    pub(in crate::inventory) pending_unnamed: u64,
    /// What the seated lane observes (latched at the seat): pending
    /// disclosures apply to a live lane, worded for its kind.
    pub(in crate::inventory) seated: SeatedLane,
    /// Distinct start-refusal lines already printed this run, at most
    /// [`SCAN_SEAL_REFUSED_LINES_MAX`]: a refused start retries every
    /// pass, and each distinct cause is printed once.
    pub(in crate::inventory) refused_lines: BTreeSet<String>,
    /// A distinct refusal line arrived past the cap (noted once).
    pub(in crate::inventory) refused_lines_overflow: bool,
    /// How long a provider is watched before the seal may open over it
    /// (zero where only the peeks count).
    pub(in crate::inventory) watch: Duration,
    /// The run still has its first scan to time.
    pub(in crate::inventory) untimed: bool,
    /// Since when each provider of the last peek has been present.
    pub(in crate::inventory) since: std::collections::BTreeMap<ScanSealProvider, Instant>,
    /// The first successful peek: the watch of a set with no provider.
    pub(in crate::inventory) first_peek: Option<Instant>,
}

/// What the lane the scan seal seated observes, for the pending
/// disclosure of providers it left out.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SeatedLane {
    /// No live lane (not seated, or a shell): nothing is narrowed.
    #[default]
    Inert,
    /// A live ordinary lane: instance semantics, no per-key rows.
    Ordinary,
    /// A live journal-linked lane: per-key tracking.
    KeyTracking,
}

impl SeatedLane {
    /// The pending disclosure's subject for this lane.
    pub(crate) fn pending_subject(self) -> &'static str {
        match self {
            Self::KeyTracking => SCAN_SEAL_PENDING_SUBJECT,
            Self::Ordinary | Self::Inert => SCAN_SEAL_ORDINARY_PENDING_SUBJECT,
        }
    }

    /// The pending reason for one provider path left out of this lane.
    pub(crate) fn pending_reason(self, path: &str) -> String {
        match self {
            Self::KeyTracking => scan_seal_pending_reason(path),
            Self::Ordinary | Self::Inert => scan_seal_ordinary_pending_reason(path),
        }
    }

    /// The pending reason for a library the start went on without; `Inert` when
    /// no start succeeded.
    pub(crate) fn left_out_reason(self, path: &str, why: NotTracked) -> String {
        match self {
            Self::KeyTracking => scan_seal_left_out_reason(path, why),
            Self::Ordinary => scan_seal_ordinary_left_out_reason(path, why),
            Self::Inert => scan_seal_unstarted_left_out_reason(path, why),
        }
    }

    /// The aggregate pending reason past the named cap.
    pub(crate) fn unnamed_reason(self, sightings: u64) -> String {
        match self {
            Self::KeyTracking => scan_seal_pending_unnamed_reason(sightings),
            Self::Ordinary | Self::Inert => scan_seal_ordinary_pending_unnamed_reason(sightings),
        }
    }
}

/// Distinct start-refusal lines printed per run; a further distinct
/// line is replaced by one notice (the refusal itself is still recorded
/// as the lane's unavailability gap).
pub(crate) const SCAN_SEAL_REFUSED_LINES_MAX: usize = 16;

/// Distinct pending providers named per run; later sightings are
/// counted in one aggregate disclosure instead.
pub(crate) const SCAN_SEAL_PENDING_NAMED_MAX: usize = 256;

/// A provider's identity across scan mints (see [`stable_peek_identities`]).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum ScanSealProvider {
    /// The provider's pin and whole-file digest.
    Content(crate::discovery::identity::PinnedContentKey),
    /// A scripted stand-in for the seal twins.
    #[cfg(test)]
    Scripted(crate::discovery::identity::PinnedObjectId),
}

/// Which providers a start attempt mints over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ScanSealAdmission {
    /// Every complete provider in the current scan (an empty floor, a
    /// horizon with no stayed provider, or a failed peek).
    All,
    /// Only these providers: they stayed the whole settle window.
    Stayed(BTreeSet<ScanSealProvider>),
}

/// One settle decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SettleStep {
    /// Attempt the start now over the admitted providers: providers
    /// stayed (and none present at the opening is still settling), the
    /// whole set held, the horizon passed, or the peek failed (the start
    /// then discloses its own refusal).
    Start(ScanSealAdmission),
    /// Hold the start back this pass.
    Wait(SettleProgress),
}

/// What the waiting operator line reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SettleProgress {
    /// The longest consecutive presence of any provider, in peeks.
    pub(crate) longest: u32,
    /// Providers that arrived since the previous peek.
    pub(crate) arrived: usize,
    /// Providers that left since the previous peek.
    pub(crate) departed: usize,
    /// How much of the watch time is still to run.
    pub(crate) time_left: Duration,
}

impl ScanSealSettle {
    /// The settle of a run whose later passes skip unchanged processes:
    /// peeks and time.
    pub(crate) fn for_run() -> Self {
        Self {
            untimed: true,
            ..Self::default()
        }
    }

    /// The peeks are also the time a browser needs to load its provider, and
    /// a provider that appears after the opening is left out for good, so
    /// passes that skip unchanged processes must not shorten that time. The
    /// first scan reads every process, as each scan did without the skip:
    /// the run watches as long as the pauses and scans between eight such
    /// peeks take. There is no limit in seconds; the horizon of
    /// [`SCAN_SEAL_MAX_SETTLE_PASSES`] still ends the wait. On an overloaded
    /// machine that can start later than without the skip. Measured once, with
    /// a 25 s first scan: at the horizon, about 175 s in; without the skip,
    /// where each later scan read everything, though faster than the first, at
    /// pass 16, about 150 s in. It is kept: a limit would leave a late provider
    /// out exactly there. Only the first call counts.
    pub(in crate::inventory) fn time_first_scan(&mut self, took: Duration) {
        if std::mem::take(&mut self.untimed) {
            self.watch = (took + POLL_INTERVAL) * (SCAN_SEAL_STABLE_PEEKS - 1);
        }
    }

    /// Feed one scan's peek (`None` = it minted no subset: the mint
    /// failed or the scan reconciled no provider) and decide.
    pub(crate) fn observe(&mut self, peek: Option<BTreeSet<ScanSealProvider>>) -> SettleStep {
        self.observe_at(peek, crate::clock::now())
    }

    /// [`Self::observe`] with the time of the peek given.
    pub(crate) fn observe_at(
        &mut self,
        peek: Option<BTreeSet<ScanSealProvider>>,
        now: Instant,
    ) -> SettleStep {
        let Some(set) = peek else {
            self.streaks.clear();
            self.since.clear();
            self.same_runs = 0;
            self.settling = None;
            let step = self.start(ScanSealAdmission::All);
            self.admitted = None;
            return step;
        };
        let (arrived, departed) = match &self.last {
            Some(last) => (set.difference(last).count(), last.difference(&set).count()),
            None => (0, 0),
        };
        if self.last.is_some() && arrived + departed > 0 {
            self.changed = true;
        }
        if self.last.as_ref() == Some(&set) {
            self.same_runs += 1;
        } else {
            self.same_runs = 1;
        }
        self.streaks.retain(|id, _| set.contains(id));
        for id in &set {
            *self.streaks.entry(id.clone()).or_insert(0) += 1;
        }
        self.since.retain(|id, _| set.contains(id));
        for id in &set {
            self.since.entry(id.clone()).or_insert(now);
        }
        let first_peek = *self.first_peek.get_or_insert(now);
        self.last = Some(set.clone());
        let stayed: BTreeSet<ScanSealProvider> = self
            .streaks
            .iter()
            .filter(|(_, streak)| **streak >= SCAN_SEAL_STABLE_PEEKS)
            .map(|(id, _)| id.clone())
            .collect();
        // The eight peeks are also time for the application's provider to
        // appear, counted from the longest-watched provider that stayed.
        let watched_from = if set.is_empty() {
            Some(first_peek)
        } else {
            stayed
                .iter()
                .filter_map(|id| self.since.get(id))
                .min()
                .copied()
        };
        let time_left = watched_from.map_or(Duration::ZERO, |from| {
            self.watch
                .saturating_sub(now.saturating_duration_since(from))
        });
        let watched = time_left.is_zero();
        if stayed.is_empty() || !watched {
            // The opening provider left before a start: the next opening
            // waits for its own younger providers.
            self.settling = None;
        } else {
            // The seal opens: whoever is present and younger now is
            // waited for; later arrivals are never added.
            let settling = self
                .settling
                .get_or_insert_with(|| set.difference(&stayed).cloned().collect());
            settling.retain(|id| set.contains(id) && !stayed.contains(id));
        }
        let longest = self.longest();
        if self.same_runs >= SCAN_SEAL_STABLE_PEEKS && watched {
            // The floor: an unchanged set, every member stayed. It
            // admits exactly that set, so the start mint never plans or
            // pins a provider that appeared after the last peek (one
            // deleted before attach would refuse the start), and later
            // arrivals are named as pending. An empty set has nothing to
            // restrict and seats unrestricted as before.
            return self.start(if stayed.is_empty() {
                ScanSealAdmission::All
            } else {
                ScanSealAdmission::Stayed(stayed)
            });
        }
        if !stayed.is_empty() && self.settling.as_ref().is_some_and(BTreeSet::is_empty) {
            return self.start(ScanSealAdmission::Stayed(stayed));
        }
        // The horizon counts this pass: seat instead of waiting past it.
        if self.waited + 1 >= SCAN_SEAL_MAX_SETTLE_PASSES {
            let admission = if stayed.is_empty() {
                ScanSealAdmission::All
            } else {
                ScanSealAdmission::Stayed(stayed)
            };
            return self.start(admission);
        }
        self.waited += 1;
        SettleStep::Wait(SettleProgress {
            longest,
            arrived,
            departed,
            time_left,
        })
    }

    pub(in crate::inventory) fn start(&mut self, admission: ScanSealAdmission) -> SettleStep {
        // An unrestricted start mints this pass's peeked set: later
        // arrivals are as untracked as after a restricted start.
        self.admitted = match &admission {
            ScanSealAdmission::All => self.last.clone(),
            ScanSealAdmission::Stayed(stayed) => Some(stayed.clone()),
        };
        SettleStep::Start(admission)
    }

    /// The longest consecutive presence of any provider still minted.
    pub(crate) fn longest(&self) -> u32 {
        self.streaks.values().copied().max().unwrap_or(0)
    }

    /// A peek has succeeded at least once.
    pub(crate) fn peeked(&self) -> bool {
        self.last.is_some()
    }

    /// Remember the display paths of the latest successful peek.
    pub(in crate::inventory) fn note_paths(
        &mut self,
        paths: &std::collections::BTreeMap<ScanSealProvider, String>,
    ) {
        self.paths = paths.clone();
    }

    /// Unadmitted-provider pass sightings past the named cap, taken once.
    pub(in crate::inventory) fn take_pending_unnamed(&mut self) -> u64 {
        std::mem::take(&mut self.pending_unnamed)
    }

    /// Providers in `present` that the last start did not admit and that
    /// were not disclosed yet, with their display paths (sorted, each
    /// once per run). Empty when the start admitted every provider.
    pub(in crate::inventory) fn take_pending(
        &mut self,
        present: &BTreeSet<ScanSealProvider>,
    ) -> Vec<String> {
        let Some(admitted) = &self.admitted else {
            return Vec::new();
        };
        let fresh: Vec<ScanSealProvider> = present
            .iter()
            .filter(|id| !admitted.contains(*id) && !self.pending_noted.contains(*id))
            .cloned()
            .collect();
        let mut paths = Vec::new();
        for id in fresh {
            if self.pending_noted.len() >= SCAN_SEAL_PENDING_NAMED_MAX {
                self.pending_unnamed = self.pending_unnamed.saturating_add(1);
                continue;
            }
            if let Some(path) = self.paths.get(&id) {
                paths.push(path.clone());
            }
            self.pending_noted.insert(id);
        }
        paths.sort();
        paths.dedup();
        paths
    }

    /// Test priming: `runs` identical peeks of `set` already observed.
    #[cfg(test)]
    pub(crate) fn primed(
        set: BTreeSet<crate::discovery::identity::PinnedObjectId>,
        runs: u32,
    ) -> Self {
        let set: BTreeSet<_> = set.into_iter().map(ScanSealProvider::Scripted).collect();
        let mut settle = Self::default();
        for _ in 0..runs {
            let _ = settle.observe(Some(set.clone()));
        }
        settle
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(ids: &[u32]) -> BTreeSet<ScanSealProvider> {
        ids.iter()
            .map(|id| ScanSealProvider::Scripted(crate::discovery::identity::PinnedObjectId(*id)))
            .collect()
    }

    /// A run whose first peek comes `first` after the start and every
    /// later one `every` after the one before, showing `providers` at each
    /// time, until the seal opens: how long after the first peek, after
    /// how many peeks, and whom it admits.
    fn open(
        first: Duration,
        every: Duration,
        providers: impl Fn(Duration) -> BTreeSet<ScanSealProvider>,
    ) -> (Duration, u32, ScanSealAdmission) {
        let mut settle = ScanSealSettle::for_run();
        settle.time_first_scan(first);
        let start = crate::clock::now();
        for pass in 0..SCAN_SEAL_MAX_SETTLE_PASSES {
            let at = first + every * pass;
            if let SettleStep::Start(admission) = settle.observe_at(Some(providers(at)), start + at)
            {
                return (at - first, pass + 1, admission);
            }
        }
        panic!("the seal never opened");
    }

    const SECOND: Duration = Duration::from_secs(1);
    const HALF: Duration = Duration::from_millis(500);

    #[test]
    fn a_provider_arriving_after_eight_fast_peeks_is_admitted_on_a_loaded_machine() {
        // A 4 s first scan, then passes that skip: eight peeks are over
        // 14.5 s after the start, the provider arrives at 26 s.
        let (at, _, admission) = open(SECOND * 4, HALF * 3, |at| {
            if at < SECOND * 26 {
                set(&[1])
            } else {
                set(&[1, 2])
            }
        });
        assert_eq!(admission, ScanSealAdmission::Stayed(set(&[1, 2])));
        assert!(at >= (SECOND * 4 + POLL_INTERVAL) * 7, "{at:?}");
    }

    #[test]
    fn a_calm_machine_does_not_watch_longer_than_without_the_skip() {
        // A 1.2 s scan and no pass faster than it: eight peeks, the pauses
        // and scans between them, and nothing on top.
        let scan = Duration::from_millis(1_200);
        let (at, passes, _) = open(scan, scan + POLL_INTERVAL, |_| set(&[1]));
        assert_eq!(passes, SCAN_SEAL_STABLE_PEEKS);
        assert_eq!(at, (scan + POLL_INTERVAL) * 7);
        assert!(at <= SECOND * 20, "{at:?}");
    }

    #[test]
    fn the_watch_is_as_long_as_the_peeks_took_without_the_skip() {
        // Quiet machine, no pass faster than the first: eight peeks, as
        // before.
        let (_, passes, _) = open(HALF, HALF * 3, |_| set(&[1]));
        assert_eq!(passes, SCAN_SEAL_STABLE_PEEKS);
        // Later passes skip and get faster: the same time is still watched.
        let (at, passes, _) = open(HALF, Duration::from_millis(1_100), |_| set(&[1]));
        assert!(passes > SCAN_SEAL_STABLE_PEEKS, "{passes}");
        assert!(at >= HALF * 21 && at < HALF * 24, "{at:?}");
    }

    #[test]
    fn the_seal_needs_both_the_peeks_and_the_time() {
        // Fast passes: the time decides.
        let watch = (SECOND * 3 + POLL_INTERVAL) * 7;
        for providers in [set(&[1]), set(&[])] {
            let (at, _, _) = open(SECOND * 3, SECOND, |_| providers.clone());
            assert_eq!(at, watch);
        }
        // Slow passes: the eight peeks decide, as before.
        let (_, passes, _) = open(SECOND * 3, SECOND * 5, |_| set(&[1]));
        assert_eq!(passes, SCAN_SEAL_STABLE_PEEKS);
        // A provider seen late is watched from when it was seen.
        let (at, _, _) = open(SECOND * 3, SECOND, |at| {
            if at < SECOND * 8 { set(&[]) } else { set(&[1]) }
        });
        assert_eq!(at, SECOND * 5 + watch);
    }
}
