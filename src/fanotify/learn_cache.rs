//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/fanotify.rs

use super::*;
use crate::discovery::identity::kernel_key::{FileId, KernelFile, OpenedAs};
use scopekit_identity::file::keys::StatFileId;

/// One provider file the drain proved on held bytes: the open fd pins the
/// exact inode across process death, rename and delete, so the engine's
/// pin opens `/proc/self/fd/N` and never re-resolves a pathname.
pub(crate) struct LearnedCandidate {
    /// Held `O_RDONLY` event fd. Pins the file; the pin worker opens
    /// `/proc/self/fd/N` while this is alive.
    pub(crate) file: std::fs::File,
    /// The stamp of the held fd when it was proved: which file was actually
    /// opened, and in which state. Display only travels beside it.
    pub(crate) stamp: Stamp,
    /// Readlink of the event fd at first sight: display spelling only,
    /// never opened, never identity.
    pub(crate) display_path: String,
    /// Which file of the kernel it is, asked when it was opened.
    pub(crate) kernel: Option<KernelFile>,
    /// `/proc/<loader>/exe` at first sight, or the finite reason below.
    pub(crate) loader_exe: Option<String>,
    pub(crate) loader_unknown_reason: Option<&'static str>,
    /// The loading process's pinned incarnation at first sight,
    /// captured from the event pidfd while it provably still lived
    /// (pid, start time, mount namespace). Staging resolves the held
    /// fd's mount through this process's mount table only while the
    /// pin still verifies — exit, PID reuse or a namespace move
    /// refuses with the named gap instead of consulting another
    /// process's table. `None` when the loader was already gone (the
    /// metadata pid still tallies the load, but never authorizes a
    /// lookup), and always `None` for run-learned files, which keep
    /// proving through the observer table: the loader fallback is
    /// drain-only by scope, so a run-learned file on a foreign mount
    /// still skips with the named missing-mount reason instead of
    /// healing.
    pub(crate) loader_pid: Option<LoaderPid>,
    /// Synthesized by owned-run scan learning (E1) rather than the
    /// fanotify drain: the proving mapper is a transient descendant,
    /// so transient scan coverage does not exempt the file from
    /// staging (the drain's exemption assumes a stable mapper).
    pub(crate) run_learned: bool,
    /// The proving view was still retained when the proof was taken:
    /// a run-learned file from a retained prover over a scan-covered
    /// key stages silently (ordinary discovery already observes its
    /// calls), while a transient prover's staging still owes the
    /// first-use row. Always false for drain candidates.
    pub(crate) proving_retained: bool,
}

impl LearnedCandidate {
    pub(crate) fn opened_as(&self) -> OpenedAs {
        OpenedAs {
            stamp: self.stamp,
            kernel: self.kernel,
        }
    }

    pub(crate) fn id(&self) -> FileId {
        self.opened_as().id()
    }
}

/// Drain-to-engine messages. `Load` tallies post-send opens so the staged
/// note counts the missed runs; it carries no fd and no path.
pub(crate) enum LearnMsg {
    Candidate(LearnedCandidate),
    Load {
        stamp: Stamp,
        pid: u32,
    },
    /// A proof stayed unproven on a file that sat still under it:
    /// the engine files one gap row per fixed name plus the
    /// aggregate count. Sent once per generation (with the doubt
    /// park); carries the fixed name only, never a path or bytes.
    ProofGap {
        reason: p11scope_manifest::identity::ProofGapReason,
    },
    QueueOverflow,
    /// A mark pass left a visible filesystem uncovered (for example a
    /// newly mounted filesystem after the post-setup capability shed
    /// took `CAP_SYS_ADMIN`): learning is degraded there, filed once
    /// as a named gap while the capture continues (data-always).
    Unavailable,
}

/// Why the drain could not start: the capture keeps today's gaps (and a
/// `-v` line), never a fatal.
#[derive(Debug)]
pub(crate) struct LearnAbsent {
    pub(crate) reason: String,
}

/// Parked stable doubts per generation, so a persistently unprovable
/// file (a decoy layout, a truncated table) is examined once per
/// generation instead of re-read on every open. Doubts are rare next
/// to decisions, so the park is small.
pub(crate) const LEARN_DOUBT_CAP: usize = 4096;

/// Parked gap reasons name the outcome, never file bytes; truncate
/// defensively so the park's memory stays bounded whatever an OS
/// error string carries.
pub(crate) const LEARN_DOUBT_REASON_CHARS: usize = 512;

/// Unsettled proofs per file before the churn files its gap: one or
/// two mid-proof moves are a transient race (an install landing
/// mid-capture) that the next open settles silently; three wasted
/// proofs prove churn worth naming. Filing never seals: retrying
/// continues, and a later settle still proves.
pub(crate) const LEARN_UNSETTLED_STRIKES: u8 = 3;

/// Per-generation drain decision: each file generation is proved at most
/// once. Keys identity only; paths never enter the cache.
#[derive(Debug, Default)]
pub(crate) struct LearnCache {
    pub(super) decided: HashMap<FileGeneration, bool>,
    pub(super) doubted: HashMap<FileGeneration, String>,
    /// Churn strikes per file, birth included: a successor under reused
    /// numbers strikes fresh instead of inheriting stale ones.
    pub(super) unstable: HashMap<StatFileId, u8>,
    /// Files a look admitted as a possible provider, whatever it then
    /// concluded, by identity: a provider rewritten in place passes
    /// through states with no ELF header, and that churn still counts.
    pub(super) admitted: HashSet<StatFileId>,
}

impl LearnCache {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.decided.len() + self.doubted.len()
    }

    pub(crate) fn note_admitted(&mut self, identity: StatFileId) {
        if self.admitted.len() >= LEARN_CACHE_CAP {
            self.admitted.clear();
        }
        self.admitted.insert(identity);
    }

    pub(crate) fn was_admitted(&self, identity: StatFileId) -> bool {
        self.admitted.contains(&identity)
    }

    /// Whether this generation still needs its one check.
    pub(crate) fn needs_check(&self, generation: FileGeneration) -> bool {
        !self.decided.contains_key(&generation)
    }

    pub(crate) fn note_decided(&mut self, generation: FileGeneration, provider: bool) {
        // A settled verdict ends the churn episode: later moves
        // strike fresh instead of inheriting stale ones.
        self.unstable.remove(&generation.numbers());
        self.decided.insert(generation, provider);
        if self.decided.len() > LEARN_CACHE_CAP {
            self.decided.retain(|_, proved| *proved);
            // A provider storm must not grow this without bound either:
            // forgetting a proved file only re-sends its candidate,
            // which the engine dedupes by pinned identity.
            if self.decided.len() > LEARN_CACHE_CAP {
                self.decided.clear();
                self.decided.insert(generation, provider);
            }
        }
    }

    pub(crate) fn decided_provider(&self, generation: FileGeneration) -> Option<bool> {
        self.decided.get(&generation).copied()
    }

    /// Parks a stable doubt: the generation proved unprovable and had
    /// not moved when re-checked after the proof, so the same bytes
    /// would doubt again. Forgetting a doubt only re-examines once,
    /// never wrongly, so pressure drops the whole park. A parked
    /// doubt never clears and never suppresses kernel events: a new
    /// generation still reports and still proves.
    pub(crate) fn note_doubted(&mut self, generation: FileGeneration, reason: &str) {
        self.unstable.remove(&generation.numbers());
        let reason: String = reason.chars().take(LEARN_DOUBT_REASON_CHARS).collect();
        self.doubted.insert(generation, reason);
        if self.doubted.len() > LEARN_DOUBT_CAP {
            let reason = self
                .doubted
                .remove(&generation)
                .unwrap_or_else(|| "exports proof is partial".to_string());
            self.doubted.clear();
            self.doubted.insert(generation, reason);
        }
    }

    pub(crate) fn doubted_reason(&self, generation: FileGeneration) -> Option<&str> {
        self.doubted.get(&generation).map(String::as_str)
    }

    /// Records one unsettled proof for the file: it moved under its
    /// proof, so no verdict was acted on. Returns whether this
    /// strike newly reaches [`LEARN_UNSETTLED_STRIKES`] — the caller
    /// files the churn's one gap then. Strikes saturate instead of
    /// refiling; a settled verdict clears them (see `note_decided`
    /// and `note_doubted`). Pressure drops tracking like the doubt
    /// park: forgetting strikes only delays a gap, never a verdict.
    pub(crate) fn strike_unstable(&mut self, identity: StatFileId) -> bool {
        let prev = self.unstable.get(&identity).copied().unwrap_or(0);
        let next = prev.saturating_add(1).min(LEARN_UNSETTLED_STRIKES);
        self.unstable.insert(identity, next);
        if self.unstable.len() > LEARN_DOUBT_CAP {
            self.unstable.clear();
            self.unstable.insert(identity, next);
        }
        next == LEARN_UNSETTLED_STRIKES && prev != LEARN_UNSETTLED_STRIKES
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stamped(born_secs: u64) -> FileGeneration {
        scopekit_identity::Stamp::joined(
            7,
            scopekit_identity::file::change::Pin::from_parts(9, 1024, (100, 5)),
            Some(std::time::UNIX_EPOCH + std::time::Duration::from_secs(born_secs)),
        )
    }

    /// R82: the numbers returned with a new file of the same stamp,
    /// and nobody holds the old one: the old verdict must not count.
    #[test]
    fn a_new_file_under_a_decided_stamp_is_checked_again() {
        let mut cache = LearnCache::new();
        cache.note_decided(stamped(100), false);
        assert!(
            cache.needs_check(stamped(200)),
            "a new birth under a decided stamp is checked again"
        );
        assert_eq!(cache.decided_provider(stamped(200)), None);
        assert!(
            !cache.needs_check(stamped(100)),
            "the same birth stays decided"
        );
    }

    /// R82: same, for a parked doubt.
    #[test]
    fn a_new_file_under_a_doubted_stamp_is_examined_again() {
        let mut cache = LearnCache::new();
        cache.note_doubted(stamped(100), "exports proof is partial");
        assert_eq!(cache.doubted_reason(stamped(200)), None);
        assert!(cache.doubted_reason(stamped(100)).is_some());
    }

    /// R82: same, for the admission that survives in-place rewrites.
    #[test]
    fn a_new_file_under_admitted_numbers_is_not_admitted() {
        let mut cache = LearnCache::new();
        cache.note_admitted(stamped(100).numbers());
        assert!(
            !cache.was_admitted(stamped(200).numbers()),
            "a new birth under admitted numbers is not admitted"
        );
        assert!(cache.was_admitted(stamped(100).numbers()));
    }

    /// R82: same, for churn strikes: the new file strikes fresh.
    #[test]
    fn a_new_file_under_struck_numbers_strikes_fresh() {
        let mut cache = LearnCache::new();
        assert!(!cache.strike_unstable(stamped(100).numbers()));
        assert!(!cache.strike_unstable(stamped(100).numbers()));
        assert!(
            !cache.strike_unstable(stamped(200).numbers()),
            "a new birth under struck numbers strikes fresh"
        );
    }

    /// R82 on a real file system: delete the admitted file with nobody
    /// holding it open, make a new one, and ask whether the new one
    /// counts as admitted. Red before the repair where the numbers
    /// return (ext4, xfs); vacuous where they do not (run it with
    /// TMPDIR on ext4).
    #[test]
    fn a_reused_number_is_not_admitted_on_a_real_file_system() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("libcycle.so");
        std::fs::write(&path, b"bytes").unwrap();
        let first = std::fs::File::open(&path).unwrap();
        let stamp_before = crate::fanotify::file_generation(&first).unwrap();
        drop(first);
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"bytes").unwrap();
        let second = std::fs::File::open(&path).unwrap();
        let stamp_after = crate::fanotify::file_generation(&second).unwrap();
        drop(second);
        if stamp_before.numbers().bare_numbers() != stamp_after.numbers().bare_numbers() {
            eprintln!("no immediate number reuse on this file system; run with TMPDIR on ext4");
            return;
        }
        if stamp_before.numbers() == stamp_after.numbers() {
            eprintln!("the new file has the same birth; nothing to tell apart");
            return;
        }
        let mut cache = LearnCache::new();
        cache.note_admitted(stamp_before.numbers());
        assert!(
            !cache.was_admitted(stamp_after.numbers()),
            "a reused number is not admitted"
        );
    }
}
