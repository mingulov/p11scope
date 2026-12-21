//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Extensive-mode executable dependency hints (6.14 Option B, D-transitive).
//!
//! A process that exits before its first caller binding leaves a
//! `pid_descendant_gaps` gap with no caller record. In extensive mode
//! (`--track-short-lived`, default OFF) the kernel records the exec-time
//! executable identity (`exe_file` device + inode) in the EXEC record, and
//! this module turns a gap hit into a bounded static-linkage hint:
//! does the dead process's executable (transitively, depth 2) name a
//! pinned watched provider, or the one PKCS#11 loader SONAME?
//!
//! Contract: `docs/privacy/allowlist-v3.md` (extensive-mode executable
//! dependency hints, Rows A–D, ratified D-transitive). A hint is never a
//! call, never a verdict, and never merged into observed-call or
//! caller-attribution shares. Over-budget or unverifiable analyses are
//! `unknown`, never partial-as-complete. Exit records are not receipts
//! (R57): nothing here settles birth, admission, absence, or calls.

use crate::discovery::identity::PinnedObjects;
use crate::process::ProcessView;
use p11scope_ebpf_common::DiscoveryRecord;
use p11scope_manifest::identity::open_regular;
use p11scope_manifest::maps::{Device, ObjectKey};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{FileExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};

/// Row D (D-transitive): the executable is depth 0, its `DT_NEEDED`
/// names are name-tested and resolved at depth 1, their names at depth 2.
/// Depth-2 objects are opened, identity-verified, parsed, and
/// SONAME-checked, but their own names are never examined: a provider
/// named only past depth 2 is out of scope, and the in-scope set
/// completes without it.
pub(crate) const HINT_MAX_DEPTH: u32 = 2;
/// Row D: at most 32 ELF objects opened per analysis, counting the
/// executable and every candidate attempt (failed parses and
/// SONAME mismatches included), reserved before each open.
pub(crate) const HINT_MAX_OBJECTS_PER_ANALYSIS: usize = 32;
/// Row D: at most 128 examined `DT_NEEDED` edges per analysis.
pub(crate) const HINT_MAX_EDGES_PER_ANALYSIS: usize = 128;
/// Row D: at most 1 MiB of ELF spans examined per executable analysis,
/// charging every span read including duplicates and failed parses.
pub(crate) const HINT_MAX_BYTES_PER_ANALYSIS: u64 = 1024 * 1024;
/// Row D: at most 64 MiB of ELF spans examined per capture.
pub(crate) const HINT_MAX_BYTES_PER_CAPTURE: u64 = 64 * 1024 * 1024;
/// Row D: at most 1,024 retained verdict-cache entries per capture.
pub(crate) const HINT_MAX_VERDICT_CACHE_ENTRIES: usize = 1024;
/// Row D: a needed-name string longer than 255 bytes voids the analysis.
pub(crate) const HINT_MAX_NEEDED_NAME_BYTES: usize = 255;
/// Implementation ceiling (narrowing): the scan-learned path cache keeps
/// at most 4,096 entries and stops retaining when full.
pub(crate) const HINT_MAX_PATH_CACHE_ENTRIES: usize = 4096;
/// Implementation ceiling (narrowing): pending exe identities, one per
/// PID, bounded like the unmatched-exit ledger they feed.
pub(crate) const HINT_MAX_EXE_STASH_ENTRIES: usize = 256;
/// Row C: the loader vocabulary is exactly this one SONAME.
pub(crate) const HINT_LOADER_SONAME: &[u8] = b"libp11-kit.so.0";
/// Row C: every hint publication carries this label plus its scope.
pub(crate) const STATIC_HINT_LABEL: &str = "STATIC HINT";
/// Row C/D: the scope string published beside every hint split.
pub(crate) const STATIC_HINT_SCOPE_D_TRANSITIVE: &str = "D-transitive depth=2 objects<=32 edges<=128 exe-bytes<=1MiB capture-bytes<=64MiB names<=255B verdicts<=1024";

/// Row C: the finite per-gap hint classes. The publication keys
/// (`links_provider`, `links_pkcs11_loader`,
/// `no_static_link_within_scope`, `unknown`) live with the renderer;
/// analysis compares variants, never strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StaticHint {
    LinksProvider,
    LinksPkcs11Loader,
    NoStaticLinkWithinScope,
    Unknown,
}

/// Row C: per-gap classification counts. The four counts sum to the
/// analyzed unmatched-exit subpopulation, never to `pid_descendant_gaps`
/// itself (admissions and overflow sentinels carry no hint). Nominally
/// `pub` for the `render::Evidence` field; the module stays
/// `pub(crate)`, so no new nameable public API escapes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GapExeHints {
    pub links_provider: u64,
    pub links_pkcs11_loader: u64,
    pub no_static_link_within_scope: u64,
    pub unknown: u64,
}

impl GapExeHints {
    /// Test-assertion API: production render emits the four counts, no
    /// total, so this stays out of non-test builds.
    #[cfg(test)]
    pub(crate) fn total(self) -> u64 {
        self.links_provider
            .saturating_add(self.links_pkcs11_loader)
            .saturating_add(self.no_static_link_within_scope)
            .saturating_add(self.unknown)
    }

    fn count(&mut self, hint: StaticHint) {
        let cell = match hint {
            StaticHint::LinksProvider => &mut self.links_provider,
            StaticHint::LinksPkcs11Loader => &mut self.links_pkcs11_loader,
            StaticHint::NoStaticLinkWithinScope => &mut self.no_static_link_within_scope,
            StaticHint::Unknown => &mut self.unknown,
        };
        *cell = cell.saturating_add(1);
    }
}

/// Raw kernel exe-file identity words from an EXEC record: the raw
/// `s_dev` (`dev_t`, never a userspace `st_dev`) and `i_ino`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ExeIdentity {
    pub dev: u64,
    pub ino: u64,
}

impl ExeIdentity {
    /// Both words zero means the kernel recorded nothing: extensive
    /// mode off, an old producer, or a failed kernel read. A zero pair
    /// never addresses a file.
    pub(crate) fn absent(self) -> bool {
        self.dev == 0 && self.ino == 0
    }
}

/// Decode the kernel kdev_t `(major, minor)` pair from a raw `s_dev`
/// word through the one shared decode ([`Device::from_kdev`]), the
/// same decode the watched-file calibration and the unidentified-caller
/// maps probe use. `libc::major`/`libc::minor` would misread the raw word.
pub(crate) fn kdev_key(dev: u64, ino: u64) -> ObjectKey {
    ObjectKey {
        device: Device::from_kdev(dev),
        inode: ino,
    }
}

/// Row A scan sink: learn one scanned view's executable `(dev, ino)`
/// → path pair while its generation pin holds. The readlink and the
/// `fstat` run inside the same `run_while_same` bracket as the scan's
/// own exe read, so a reused PID fails the bracket instead of teaching
/// a wrong pair; the analysis re-verifies on reopen either way.
/// Silent on every failure: an unlearned binary classifies `unknown`,
/// never guessed. A free function so scan sites holding
/// `&self.views[..]` can pass disjoint field borrows.
pub(crate) fn learn_view_exe(state: &mut ExtensiveState, view: &ProcessView) {
    if !state.enabled() {
        return;
    }
    let pid = view.pid();
    let learned = view.run_while_same(|| {
        let path = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
        let meta = std::fs::metadata(&path).ok()?;
        let key = cache_key_of_metadata(&meta);
        Some((key, path))
    });
    if let Ok(Some((key, path))) = learned {
        state.learn_scan_path(key, &path);
    }
}

/// The scan-learned cache key for `fstat` metadata: the same
/// major/minor/inode triple [`kdev_key`] decodes the kernel pair into,
/// so a recorded pair meets its learned path.
pub(crate) fn cache_key_of_metadata(meta: &std::fs::Metadata) -> ObjectKey {
    ObjectKey {
        device: Device {
            major: u64::from(libc::major(meta.dev())),
            minor: u64::from(libc::minor(meta.dev())),
        },
        inode: meta.ino(),
    }
}

/// One watched provider the Row B name test matches against: the pinned
/// path plus its SONAME bytes, or the path basename when no SONAME is
/// known. Snapshot at attach; SONAMEs and basenames are stable across
/// file replacement, so the name test cannot go stale. The raw
/// `(dev, ino)` pair re-verifies the pinned path on every reopen, so an
/// edge followed into a replaced file voids instead of misreading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WatchedProvider {
    pub path: PathBuf,
    pub soname: Vec<u8>,
    pub dev: u64,
    pub ino: u64,
}

/// A pending exe identity: seeded from an EXEC record, consumed at most
/// once by a later unmatched exit, in timestamp order. PID-keyed with
/// timestamp-ordered consume-once: Detailed seeding requires the
/// producer ticket, aggregate seeding (7.10b) does not, and consumption
/// requires the stash timestamp to precede the exit timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StashedExe {
    dev: u64,
    ino: u64,
    exec_ts_ns: u64,
}

/// One dependency object whose parsed content supports a cached
/// verdict: its recorded identity plus the size/mtime/ctime snapshot
/// taken inside its stability bracket. A cache hit must reproduce
/// every recorded snapshot exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DepProof {
    dev: u64,
    ino: u64,
    size: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
}

/// A cached per-executable verdict with the identity snapshot a hit
/// must reproduce exactly: same file (dev, ino) and unchanged
/// size/mtime/ctime, so an in-place modification never serves stale.
/// Transitive verdicts also carry every intermediate dependency
/// snapshot, the candidate count each resolution chose from, and the
/// effective watched-name list the name test used: a hit revalidates
/// all of it, so a changed, removed or newly shadowed dependency
/// refuses the hit instead of serving stale. Only completed
/// non-`unknown` verdicts from a clean walk (no failed candidate
/// attempts, no latched early verdict) are cached: `unknown` means
/// the in-scope set never completed, and a later scan may learn the
/// missing path, so an `unknown` is always re-attempted.
#[derive(Debug, Clone, PartialEq, Eq)]
struct VerdictEntry {
    hint: StaticHint,
    size: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
    deps: Vec<DepProof>,
    resolutions: Vec<(Vec<u8>, usize)>,
    watched_names: Vec<Vec<u8>>,
}

/// Per-walk accounting and cache proof: objects reserved so far
/// (the executable counts as the first), the dependency snapshots
/// behind the verdict, the candidate count per resolved name, and
/// whether the walk stayed clean enough for its verdict to be
/// cacheable under revalidation.
#[derive(Debug, Default)]
struct WalkProof {
    objects: usize,
    deps: Vec<DepProof>,
    resolutions: Vec<(Vec<u8>, usize)>,
    clean: bool,
}

/// The raw `(dev, ino)` pair the kernel records for the file behind an
/// open handle: `fstat` major/minor recombined into the kernel kdev_t
/// layout through the one shared encode ([`Device::to_kdev`]) plus the
/// inode. Comparing this against the recorded pair is the same-file
/// proof; the path alone never is.
fn identity_of(file: &File) -> std::io::Result<(u64, u64)> {
    let meta = file.metadata()?;
    let device = Device {
        major: u64::from(libc::major(meta.dev())),
        minor: u64::from(libc::minor(meta.dev())),
    };
    Ok((device.to_kdev(), meta.ino()))
}

fn snapshot_of(file: &File) -> std::io::Result<(u64, i64, i64, i64, i64)> {
    let meta = file.metadata()?;
    Ok((
        meta.size(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.ctime(),
        meta.ctime_nsec(),
    ))
}

fn path_basename(path: &Path) -> Option<&[u8]> {
    path.file_name().map(|name| name.as_bytes())
}

/// Capture-local extensive-mode state. Everything here is discarded at
/// capture end; only [`GapExeHints`] counts are ever published.
#[derive(Debug, Default)]
pub(crate) struct ExtensiveState {
    enabled: bool,
    /// 7.10b: the PID target-exec consumer (exact-`--pid` scope and
    /// owned `run`), complementing the gap consumer on
    /// generation-admitting scopes. Only one consumer is active per
    /// capture; both share the caches and the capture budget below.
    pid_target: bool,
    /// 7.10b: under aggregate policy (`--mode metrics`) the kernel
    /// stamps no EXEC ticket, so the gap stash seeds from EXEC
    /// records without one. Detailed captures keep requiring the
    /// ticket; PID scope never seeds the stash.
    seed_without_ticket: bool,
    stash: BTreeMap<u32, StashedExe>,
    path_cache: BTreeMap<ObjectKey, PathBuf>,
    verdicts: BTreeMap<(u64, u64), VerdictEntry>,
    watched: Vec<WatchedProvider>,
    hints: GapExeHints,
    /// 7.10b: the validated-target-exec split, published as
    /// `target_exec_hints`. Counts only; never a call or verdict.
    target_hints: GapExeHints,
    capture_bytes_charged: u64,
    analyses_run: u64,
    /// Test-only mid-analysis mutation hooks (P2-1 stability RED).
    /// Production leaves these `None`/false; tests set them to force a
    /// pre/post snapshot mismatch or an unavailable snapshot between the
    /// brackets, deterministically exercising the Row A stability gate.
    #[cfg(test)]
    pub(crate) test_exe_mutator: Option<fn(&Path)>,
    #[cfg(test)]
    pub(crate) test_intermediate_mutator: Option<fn(&Path)>,
    #[cfg(test)]
    pub(crate) test_fail_exe_pre_snapshot: bool,
    #[cfg(test)]
    pub(crate) test_fail_exe_post_snapshot: bool,
}

impl ExtensiveState {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn set_enabled(&mut self, on: bool) {
        self.enabled = on;
    }

    /// 7.10b: allow the gap stash to seed from EXEC records
    /// without a kernel ticket (aggregate policy only; the kernel
    /// stamps no ticket there).
    pub(crate) fn set_seed_without_ticket(&mut self, on: bool) {
        self.seed_without_ticket = on;
    }

    /// 7.10b: select the PID target-exec consumer instead of the gap
    /// consumer (exact-`--pid` scope only; the engine sets this from
    /// the capture scope at arm time).
    pub(crate) fn set_pid_target(&mut self, on: bool) {
        self.pid_target = on;
    }

    pub(crate) fn enabled(&self) -> bool {
        self.enabled
    }

    /// 7.10b: the gap consumer is active on generation-admitting
    /// scopes only; the PID consumer takes its place under
    /// exact-`--pid` scope. Scope-complementary by construction.
    pub(crate) fn gap_active(&self) -> bool {
        self.enabled && !self.pid_target
    }

    /// 7.10b: the PID target-exec consumer is active under
    /// exact-`--pid` scope (profile `--pid`, owned `run`) only.
    pub(crate) fn pid_active(&self) -> bool {
        self.enabled && self.pid_target
    }

    pub(crate) fn hints(&self) -> &GapExeHints {
        &self.hints
    }

    pub(crate) fn target_hints(&self) -> &GapExeHints {
        &self.target_hints
    }

    /// Row A: learn one `(dev, ino)` → path pair from a live scan. First
    /// learned wins (bind-mounted aliases reopen the same file, and the
    /// reopen verify decides); inode 0 and a full cache retain nothing.
    /// Disabled captures learn nothing: the cache is extensive-mode
    /// scratch, and a wrong early learn would shadow a later right one.
    pub(crate) fn learn_scan_path(&mut self, key: ObjectKey, path: &Path) {
        if !self.enabled {
            return;
        }
        if key.inode == 0 || self.path_cache.contains_key(&key) {
            return;
        }
        if self.path_cache.len() >= HINT_MAX_PATH_CACHE_ENTRIES {
            return;
        }
        self.path_cache.insert(key, path.to_path_buf());
    }

    /// Row B: snapshot every pinned object as a watched provider: the
    /// observer-openable attach path, the SONAME parsed from the pinned
    /// handle, and the `fstat` identity for reopen verification.
    /// Degrades gracefully, never fails the capture: an unopenable path
    /// becomes empty (never a resolve candidate, still name-tested when
    /// a SONAME parsed), an unreadable handle becomes `(0, 0)` with an
    /// empty SONAME (basename-tested only, never resolvable). Snapshot
    /// spans charge the capture byte budget like any examined spans.
    pub(crate) fn snapshot_watched(&mut self, pinned: &PinnedObjects) {
        let ids: Vec<_> = pinned.pinned().map(|summary| summary.id).collect();
        let mut watched = Vec::with_capacity(ids.len());
        for id in ids {
            let path = pinned.attach_path_for(id).unwrap_or_default();
            let (dev, ino, soname) = match pinned.file_for(id) {
                Some(file) => {
                    let identity = identity_of(file).unwrap_or((0, 0));
                    let mut charge = 0u64;
                    let soname = read_elf_needed(file, &mut charge, self.capture_bytes_charged)
                        .map(|parsed| parsed.soname.unwrap_or_default())
                        .unwrap_or_default();
                    self.capture_bytes_charged = self.capture_bytes_charged.saturating_add(charge);
                    (identity.0, identity.1, soname)
                }
                None => (0, 0, Vec::new()),
            };
            watched.push(WatchedProvider {
                path,
                soname,
                dev,
                ino,
            });
        }
        self.watched = watched;
    }

    /// Row A: seed one pending exe identity from an EXEC record. The
    /// stash is PID-keyed with timestamp-ordered consume-once:
    /// consumption requires the stash timestamp to precede the exit
    /// timestamp. Detailed seeding additionally requires the bounded
    /// producer ticket; aggregate seeding does not. A re-exec
    /// overwrites (latest wins);
    /// a full stash evicts the smallest PID first (deterministic).
    /// 7.10b: the gap stash seeds on generation-admitting scopes
    /// only (PID scope validates target execs directly instead), and
    /// an aggregate-policy stash seeds from the admitted record
    /// itself, since the kernel stamps no ticket there.
    pub(crate) fn note_exec_record(&mut self, record: &DiscoveryRecord) {
        if !self.gap_active() {
            return;
        }
        if record.exec_task_ticket().is_none() && !self.seed_without_ticket {
            return;
        }
        let pid = (record.pid_tgid >> 32) as u32;
        if self.stash.len() >= HINT_MAX_EXE_STASH_ENTRIES && !self.stash.contains_key(&pid) {
            self.stash.pop_first();
        }
        self.stash.insert(
            pid,
            StashedExe {
                dev: record.pointers[0],
                ino: record.pointers[1],
                exec_ts_ns: record.hook_ts_ns,
            },
        );
    }

    /// An admitted PID's exits match its admission, never a gap, so its
    /// stash entry is dead. Dropping it also bounds the stash against
    /// long-lived processes that never gap.
    pub(crate) fn drop_stash_for_pid(&mut self, pid: u32) {
        self.stash.remove(&pid);
    }

    /// Row C: consume the stash for one novel unmatched exit and count
    /// exactly one hint. Consume-once: the entry is removed whether or
    /// not the analysis completes. A missing entry, a reordered entry
    /// (stash timestamp at or past the exit timestamp), or an absent
    /// exe pair counts `unknown` without analysis. Disabled captures
    /// neither consume nor count.
    pub(crate) fn classify_gap(&mut self, record: &DiscoveryRecord) -> StaticHint {
        if !self.gap_active() {
            return StaticHint::Unknown;
        }
        let pid = (record.pid_tgid >> 32) as u32;
        let stashed = self.stash.remove(&pid);
        let hint = match stashed {
            Some(stashed)
                if stashed.exec_ts_ns < record.hook_ts_ns
                    && !ExeIdentity {
                        dev: stashed.dev,
                        ino: stashed.ino,
                    }
                    .absent() =>
            {
                self.analyze_executable(stashed.dev, stashed.ino)
            }
            _ => StaticHint::Unknown,
        };
        self.hints.count(hint);
        hint
    }

    /// 7.10b: classify one validated target exec under exact-PID
    /// scope: run the shared Row B/D analysis on the recorded pair
    /// and count exactly one target hint. An absent pair counts
    /// `unknown` without analysis. The PID consumer alone feeds this
    /// split; gap and disabled captures neither analyze nor count.
    pub(crate) fn classify_target_exec(&mut self, dev: u64, ino: u64) -> StaticHint {
        if !self.pid_active() {
            return StaticHint::Unknown;
        }
        let hint = if (ExeIdentity { dev, ino }).absent() {
            StaticHint::Unknown
        } else {
            self.analyze_executable(dev, ino)
        };
        self.target_hints.count(hint);
        hint
    }

    /// Row B/D: run the bounded D-transitive analysis for one recorded
    /// `(dev, ino)` pair. A spent capture budget refuses before any work
    /// (no analysis counted); a verdict-cache hit with current same-file
    /// proof skips the reparse; anything else opens and verifies the
    /// executable (one analysis counted) and walks it.
    pub(crate) fn analyze_executable(&mut self, dev: u64, ino: u64) -> StaticHint {
        if !self.enabled || self.capture_bytes_charged >= HINT_MAX_BYTES_PER_CAPTURE {
            return StaticHint::Unknown;
        }
        if let Some(entry) = self.verdicts.get(&(dev, ino)).cloned()
            && entry.hint != StaticHint::Unknown
            && self.verify_entry(dev, ino, &entry)
        {
            return entry.hint;
        }
        // A stale or non-cacheable entry never serves; drop it so a
        // voided re-analysis cannot resurrect it.
        self.verdicts.remove(&(dev, ino));
        self.analyses_run = self.analyses_run.saturating_add(1);
        let path = self.path_cache.get(&kdev_key(dev, ino)).cloned();
        let Some(path) = path else {
            return StaticHint::Unknown;
        };
        // FIFO-safe open: O_PATH-pin, refuse non-regular, then read the
        // same inode. A plain open would block on a writerless FIFO
        // before the identity check below could refuse it.
        let Ok(exe) = open_regular(&path) else {
            return StaticHint::Unknown;
        };
        let Ok(identity) = identity_of(&exe) else {
            return StaticHint::Unknown;
        };
        if identity != (dev, ino) {
            return StaticHint::Unknown;
        }
        // Row A: the opened FD's stability bracket gates the
        // publication, not just caching. Changed or unavailable
        // identity voids to Unknown and inserts nothing.
        #[cfg(test)]
        let pre = if self.test_fail_exe_pre_snapshot {
            None
        } else {
            snapshot_of(&exe).ok()
        };
        #[cfg(not(test))]
        let pre = snapshot_of(&exe).ok();
        let Some(pre) = pre else {
            return StaticHint::Unknown;
        };
        let (hint, proof) = self.walk_dependencies(&exe, dev, ino);
        #[cfg(test)]
        if let Some(mutate) = self.test_exe_mutator {
            mutate(&path);
        }
        #[cfg(test)]
        let post = if self.test_fail_exe_post_snapshot {
            Err(std::io::Error::other("injected post-snapshot failure"))
        } else {
            snapshot_of(&exe)
        };
        #[cfg(not(test))]
        let post = snapshot_of(&exe);
        let Ok(post) = post else {
            return StaticHint::Unknown;
        };
        if pre != post {
            return StaticHint::Unknown;
        }
        // Cache only completed non-unknown verdicts from a clean walk
        // (its dependency proof revalidates on a hit), and only while
        // the cache has room (a full cache serves hits but retains
        // nothing new).
        if hint != StaticHint::Unknown
            && proof.clean
            && self.verdicts.len() < HINT_MAX_VERDICT_CACHE_ENTRIES
        {
            self.verdicts.insert(
                (dev, ino),
                VerdictEntry {
                    hint,
                    size: pre.0,
                    mtime_sec: pre.1,
                    mtime_nsec: pre.2,
                    ctime_sec: pre.3,
                    ctime_nsec: pre.4,
                    deps: proof.deps,
                    resolutions: proof.resolutions,
                    watched_names: self.effective_watched_names(),
                },
            );
        }
        hint
    }

    /// The learned or pinned path for one recorded `(dev, ino)` pair,
    /// when this capture still knows one.
    fn learned_path(&self, dev: u64, ino: u64) -> Option<PathBuf> {
        if let Some(path) = self.path_cache.get(&kdev_key(dev, ino)) {
            return Some(path.clone());
        }
        self.watched
            .iter()
            .find(|provider| (provider.dev, provider.ino) == (dev, ino))
            .map(|provider| provider.path.clone())
    }

    /// Reopen the known path and demand the recorded identity plus
    /// the recorded size/mtime/ctime snapshot. This is the same-file
    /// proof a cache hit demands of the executable and of every
    /// dependency behind a transitive verdict; anything else refuses.
    /// The reopen is not a custody grant: it supplies no birth,
    /// admission, or absence authority.
    fn verify_unchanged(&self, dev: u64, ino: u64, snapshot: (u64, i64, i64, i64, i64)) -> bool {
        let Some(path) = self.learned_path(dev, ino) else {
            return false;
        };
        // FIFO-safe open (see analyze_executable): a plain open would
        // block on a writerless FIFO before identity could refuse it.
        let Ok(file) = open_regular(&path) else {
            return false;
        };
        let Ok(identity) = identity_of(&file) else {
            return false;
        };
        if identity != (dev, ino) {
            return false;
        }
        snapshot_of(&file).is_ok_and(|snap| snap == snapshot)
    }

    /// A cache hit must reproduce the whole recorded basis: the
    /// effective watched-name list the name test used, the candidate
    /// count every resolution chose from (a newly learned candidate
    /// could shadow the recorded choice), the executable snapshot,
    /// and every intermediate dependency snapshot. Any mismatch,
    /// change or removal refuses the hit and the caller re-analyzes.
    fn verify_entry(&self, dev: u64, ino: u64, entry: &VerdictEntry) -> bool {
        if self.effective_watched_names() != entry.watched_names {
            return false;
        }
        if entry
            .resolutions
            .iter()
            .any(|(name, count)| self.candidates_for(name).len() != *count)
        {
            return false;
        }
        let exe = (
            entry.size,
            entry.mtime_sec,
            entry.mtime_nsec,
            entry.ctime_sec,
            entry.ctime_nsec,
        );
        self.verify_unchanged(dev, ino, exe)
            && entry.deps.iter().all(|dep| {
                self.verify_unchanged(
                    dep.dev,
                    dep.ino,
                    (
                        dep.size,
                        dep.mtime_sec,
                        dep.mtime_nsec,
                        dep.ctime_sec,
                        dep.ctime_nsec,
                    ),
                )
            })
    }

    /// The name each watched provider contributes to the Row B name
    /// test, in watched order: its SONAME when known, else its
    /// pinned-path basename.
    fn effective_watched_names(&self) -> Vec<Vec<u8>> {
        self.watched
            .iter()
            .map(|provider| {
                if provider.soname.is_empty() {
                    path_basename(&provider.path).unwrap_or(&[]).to_vec()
                } else {
                    provider.soname.clone()
                }
            })
            .collect()
    }

    /// Row B resolution candidates for one needed name, in the
    /// deterministic order resolution tries them: basename matches
    /// over the scan-learned path cache, then the pinned watched
    /// paths. No RUNPATH, no loader search, no directory walks.
    fn candidates_for(&self, name: &[u8]) -> Vec<(PathBuf, (u64, u64))> {
        let mut candidates: Vec<(PathBuf, (u64, u64))> = Vec::new();
        for (key, path) in &self.path_cache {
            if path_basename(path).is_some_and(|base| base == name) {
                let dev = (key.device.major << 20) | (key.device.minor & 0xfffff);
                candidates.push((path.clone(), (dev, key.inode)));
            }
        }
        for provider in &self.watched {
            if path_basename(&provider.path).is_some_and(|base| base == name) {
                candidates.push((provider.path.clone(), (provider.dev, provider.ino)));
            }
        }
        candidates
    }

    /// Row B: the provider name test. A needed name matches a watched
    /// provider by SONAME when one is known, else by pinned-path
    /// basename. The test is pure names: no file is opened.
    fn matches_watched_provider(&self, name: &[u8]) -> bool {
        self.watched.iter().any(|provider| {
            if provider.soname.is_empty() {
                path_basename(&provider.path).is_some_and(|base| base == name)
            } else {
                provider.soname == name
            }
        })
    }

    /// Row B: resolve one needed name to an opened, identity-verified,
    /// parsed dependency. Returns `None` when no candidate survives,
    /// `Some(None)` when the name resolves to an already-parsed object
    /// (the edge is charged but no new object is), and `Some(Some)`
    /// with the fresh parse otherwise. Row D object accounting
    /// reserves against the remaining allowance *before* each new
    /// candidate is opened, failed attempts included (open failures,
    /// identity mismatches, failed parses, unstable brackets and
    /// SONAME mismatches all consume), so the 32-object ceiling is a
    /// bound on opened objects, never a post-parse discovery. When the
    /// allowance is spent, only an already-parsed candidate later in
    /// the order can still resolve the name. Each attempted candidate
    /// is opened, `fstat`-verified against its learned/pinned identity,
    /// stability-bracketed around its bounded parse, and SONAME-checked
    /// (a present SONAME must equal the needed name); the first candidate
    /// to survive all five wins, the rest are tried in deterministic order.
    /// A changed or unavailable intermediate voids that candidate, so its
    /// required chain resolves nowhere and the walk voids per Row C.
    /// A successful resolution records its dependency snapshot and the
    /// candidate count it chose from for later cache revalidation;
    /// any failed attempt marks the walk unclean (uncacheable), since a
    /// rejected candidate is not part of that recorded proof.
    fn resolve_needed(
        &self,
        name: &[u8],
        charge: &mut u64,
        visited: &mut BTreeSet<(u64, u64)>,
        capture_base: u64,
        proof: &mut WalkProof,
    ) -> Option<Option<ElfNeeded>> {
        let candidates = self.candidates_for(name);
        let candidate_count = candidates.len();
        for (path, identity) in candidates {
            if visited.contains(&identity) {
                // Already parsed this analysis: the name is resolved
                // and re-parsing would double-charge bytes.
                proof.resolutions.push((name.to_vec(), candidate_count));
                return Some(None);
            }
            if proof.objects >= HINT_MAX_OBJECTS_PER_ANALYSIS {
                // No allowance to open a new object; keep scanning
                // only in case an already-parsed candidate follows.
                continue;
            }
            proof.objects += 1;
            // FIFO-safe open (see analyze_executable): a plain open would
            // block on a writerless FIFO before identity could refuse it.
            let Ok(file) = open_regular(&path) else {
                proof.clean = false;
                continue;
            };
            let Ok(found) = identity_of(&file) else {
                proof.clean = false;
                continue;
            };
            if found != identity {
                // Path replaced since learning: not the file we knew.
                proof.clean = false;
                continue;
            }
            // Row A: bracket the bounded parse. A change or an
            // unavailable snapshot voids this candidate like any other
            // failed read; span charges already taken are never refunded.
            let pre = snapshot_of(&file).ok();
            #[cfg(test)]
            if let Some(mutate) = self.test_intermediate_mutator {
                mutate(&path);
            }
            let parsed = match read_elf_needed(&file, charge, capture_base) {
                Ok(parsed) => parsed,
                Err(_) => {
                    proof.clean = false;
                    continue;
                }
            };
            let (Some(pre), Ok(post)) = (pre, snapshot_of(&file)) else {
                proof.clean = false;
                continue;
            };
            if pre != post {
                proof.clean = false;
                continue;
            }
            if let Some(soname) = parsed.soname.as_deref()
                && soname != name
            {
                proof.clean = false;
                continue;
            }
            // Marked only after a successful parse: a failed candidate
            // must not shadow an intact alias with the same identity.
            visited.insert(identity);
            proof.deps.push(DepProof {
                dev: identity.0,
                ino: identity.1,
                size: pre.0,
                mtime_sec: pre.1,
                mtime_nsec: pre.2,
                ctime_sec: pre.3,
                ctime_nsec: pre.4,
            });
            proof.resolutions.push((name.to_vec(), candidate_count));
            return Some(Some(parsed));
        }
        None
    }

    /// Row D: the D-transitive walk. Each level first name-tests every
    /// edge (charging the edge budget): a provider match returns at
    /// once, a loader match latches. Untested levels never resolve, so a
    /// later sibling's provider witness survives an earlier sibling's
    /// unresolvable name. Then each name resolves: an unresolvable name,
    /// a blown object budget, or a blown capture budget voids to the
    /// latched loader hint if the loader chain completed within budget,
    /// else to `unknown`. A clean walk with no witness is honestly
    /// negative. Charges (objects reserved before each open, edges,
    /// bytes) include duplicates and failed parses and are never
    /// refunded. The returned proof records the dependency evidence
    /// behind the hint; only a clean proof may be cached, and a hit
    /// must revalidate it. Verdicts reached through the latched-loader
    /// fallback are never clean: their basis includes an unresolved or
    /// over-budget branch the proof does not record.
    fn walk_dependencies(&mut self, exe: &File, dev: u64, ino: u64) -> (StaticHint, WalkProof) {
        // Row D: every span read checks the remaining per-capture
        // allowance before touching the file, so the direct-provider
        // early return and the empty closure cannot over-read either.
        let capture_base = self.capture_bytes_charged;
        let mut charge = 0u64;
        let mut proof = WalkProof {
            objects: 1,
            deps: Vec::new(),
            resolutions: Vec::new(),
            clean: true,
        };
        let mut edges = 0usize;
        let mut visited = BTreeSet::from([(dev, ino)]);
        let exe_parsed = match read_elf_needed(exe, &mut charge, capture_base) {
            Ok(parsed) => parsed,
            Err(_) => {
                self.capture_bytes_charged = self.capture_bytes_charged.saturating_add(charge);
                proof.clean = false;
                return (StaticHint::Unknown, proof);
            }
        };
        let mut loader_latched = false;
        let mut level = vec![exe_parsed];
        for _depth in 0..HINT_MAX_DEPTH {
            let mut next = Vec::new();
            for parsed in &level {
                for name in &parsed.needed {
                    edges += 1;
                    if edges > HINT_MAX_EDGES_PER_ANALYSIS {
                        self.capture_bytes_charged =
                            self.capture_bytes_charged.saturating_add(charge);
                        proof.clean = false;
                        return (Self::latched_or_unknown(loader_latched), proof);
                    }
                    if self.matches_watched_provider(name) {
                        self.capture_bytes_charged =
                            self.capture_bytes_charged.saturating_add(charge);
                        return (StaticHint::LinksProvider, proof);
                    }
                    if name.as_slice() == HINT_LOADER_SONAME {
                        loader_latched = true;
                    }
                }
            }
            // Level name-tested with no provider witness: resolve every
            // edge. Resolution order is deterministic (level order, then
            // needed order); the first failure voids.
            for parsed in &level {
                for name in &parsed.needed {
                    let Some(resolved) = self.resolve_needed(
                        name,
                        &mut charge,
                        &mut visited,
                        capture_base,
                        &mut proof,
                    ) else {
                        self.capture_bytes_charged =
                            self.capture_bytes_charged.saturating_add(charge);
                        proof.clean = false;
                        return (Self::latched_or_unknown(loader_latched), proof);
                    };
                    let Some(resolved) = resolved else {
                        // Already parsed: the edge was charged, no new
                        // object followed.
                        continue;
                    };
                    if self.capture_bytes_charged.saturating_add(charge)
                        > HINT_MAX_BYTES_PER_CAPTURE
                    {
                        self.capture_bytes_charged =
                            self.capture_bytes_charged.saturating_add(charge);
                        proof.clean = false;
                        return (Self::latched_or_unknown(loader_latched), proof);
                    }
                    next.push(resolved);
                }
            }
            level = next;
        }
        self.capture_bytes_charged = self.capture_bytes_charged.saturating_add(charge);
        let hint = if loader_latched {
            StaticHint::LinksPkcs11Loader
        } else {
            StaticHint::NoStaticLinkWithinScope
        };
        (hint, proof)
    }

    fn latched_or_unknown(loader_latched: bool) -> StaticHint {
        if loader_latched {
            StaticHint::LinksPkcs11Loader
        } else {
            StaticHint::Unknown
        }
    }

    #[cfg(test)]
    pub(crate) fn set_watched_for_test(&mut self, watched: Vec<WatchedProvider>) {
        self.watched = watched;
    }

    #[cfg(test)]
    pub(crate) fn analyses_run_for_test(&self) -> u64 {
        self.analyses_run
    }

    #[cfg(test)]
    pub(crate) fn stash_len_for_test(&self) -> usize {
        self.stash.len()
    }

    #[cfg(test)]
    pub(crate) fn capture_bytes_charged_for_test(&self) -> u64 {
        self.capture_bytes_charged
    }

    #[cfg(test)]
    pub(crate) fn verdicts_len_for_test(&self) -> usize {
        self.verdicts.len()
    }

    #[cfg(test)]
    pub(crate) fn path_cache_len_for_test(&self) -> usize {
        self.path_cache.len()
    }
}

/// Row B: the `DT_NEEDED` names and optional `DT_SONAME` of one object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ElfNeeded {
    pub needed: Vec<Vec<u8>>,
    pub soname: Option<Vec<u8>>,
}

/// Why one object's bounded read failed. Every variant voids the
/// analysis to `unknown`; none is ever presented as a partial result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ElfReadFailure {
    Malformed,
    OverBudget,
    NameTooLong,
}

/// One bounded span read: bytes are charged before the read, so failed
/// parses still account for the spans they attempted, and no span can
/// over-allocate past the per-analysis budget. The remaining per-capture
/// allowance is checked before touching the file, so a starved analysis
/// refuses the span instead of over-reading past the capture cap.
struct BoundedReader<'a> {
    file: &'a File,
    charge: &'a mut u64,
    capture_base: u64,
}

impl BoundedReader<'_> {
    fn read_at(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, ElfReadFailure> {
        *self.charge = self.charge.saturating_add(len as u64);
        if *self.charge > HINT_MAX_BYTES_PER_ANALYSIS {
            return Err(ElfReadFailure::OverBudget);
        }
        if self.capture_base.saturating_add(*self.charge) > HINT_MAX_BYTES_PER_CAPTURE {
            return Err(ElfReadFailure::OverBudget);
        }
        let mut buf = vec![0u8; len];
        self.file
            .read_exact_at(&mut buf, offset)
            .map_err(|_| ElfReadFailure::Malformed)?;
        Ok(buf)
    }
}

fn le_u16(bytes: &[u8]) -> u16 {
    u16::from_le_bytes([bytes[0], bytes[1]])
}

fn le_u32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn le_u64(bytes: &[u8]) -> u64 {
    u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ])
}

/// Row B: read one object's `DT_NEEDED` names and optional `DT_SONAME`
/// through bounded spans (header, program headers, dynamic array,
/// string table). Every span is charged to the per-analysis budget,
/// including spans of failed parses, and refused before reading when it
/// would exceed the remaining per-capture allowance. Both 32- and 64-bit
/// little-endian objects parse; anything else — bad magic, big-endian,
/// truncated spans, an untranslatable string-table address, an
/// unterminated name — is `Malformed`. A name longer than 255 bytes is
/// `NameTooLong`. An object with no program headers or no `PT_DYNAMIC`
/// is honestly empty (statically linked as far as `DT_NEEDED` shows),
/// not malformed.
pub(crate) fn read_elf_needed(
    file: &File,
    charge: &mut u64,
    capture_base: u64,
) -> Result<ElfNeeded, ElfReadFailure> {
    let mut reader = BoundedReader {
        file,
        charge,
        capture_base,
    };
    let ehdr = reader.read_at(0, 64)?;
    if ehdr[0..4] != [0x7f, b'E', b'L', b'F'] {
        return Err(ElfReadFailure::Malformed);
    }
    let bits32 = match ehdr[4] {
        1 => true,
        2 => false,
        _ => return Err(ElfReadFailure::Malformed),
    };
    if ehdr[5] != 1 {
        return Err(ElfReadFailure::Malformed);
    }
    let (phoff, phentsize, phnum) = if bits32 {
        (
            u64::from(le_u32(&ehdr[0x1c..0x20])),
            usize::from(le_u16(&ehdr[0x2a..0x2c])),
            le_u16(&ehdr[0x2c..0x2e]),
        )
    } else {
        (
            le_u64(&ehdr[0x20..0x28]),
            usize::from(le_u16(&ehdr[0x36..0x38])),
            le_u16(&ehdr[0x38..0x3a]),
        )
    };
    if phnum == 0 {
        return Ok(ElfNeeded {
            needed: Vec::new(),
            soname: None,
        });
    }
    if phnum == 0xffff {
        return Err(ElfReadFailure::Malformed);
    }
    let min_entsize = if bits32 { 32 } else { 56 };
    if phentsize < min_entsize {
        return Err(ElfReadFailure::Malformed);
    }
    let phdrs = reader.read_at(phoff, usize::from(phnum) * phentsize)?;
    let mut loads = Vec::new();
    let mut dynamic: Option<(u64, u64, u64)> = None;
    let mut dynamics = 0;
    for index in 0..usize::from(phnum) {
        let base = index * phentsize;
        let p_type = le_u32(&phdrs[base..base + 4]);
        let word = |at32: usize, at64: usize| match bits32 {
            true => u64::from(le_u32(&phdrs[base + at32..base + at32 + 4])),
            false => le_u64(&phdrs[base + at64..base + at64 + 8]),
        };
        let (p_offset, p_vaddr, p_filesz) = (word(4, 8), word(8, 16), word(16, 32));
        if p_type == 1 {
            loads.push(p11scope_manifest::elf::LoadSegment {
                vaddr: p_vaddr,
                offset: p_offset,
                filesz: p_filesz,
                memsz: word(20, 40),
                executable: false,
            });
        } else if p_type == 2 {
            dynamics += 1;
            dynamic.get_or_insert((p_offset, p_vaddr, p_filesz));
        }
    }
    let Some((dyn_off, dyn_vaddr, dyn_filesz)) = dynamic else {
        return Ok(ElfNeeded {
            needed: Vec::new(),
            soname: None,
        });
    };
    let entsize = if bits32 { 8u64 } else { 16u64 };
    if dyn_filesz % entsize != 0 {
        return Err(ElfReadFailure::Malformed);
    }
    let dyn_bytes = reader.read_at(dyn_off, dyn_filesz as usize)?;
    // Loader memory translates through the one loader view: a dynamic
    // array the loader does not read at `p_offset`, or an overlapping or
    // wrapping layout, is malformed here (never a wrong answer).
    let loader = p11scope_manifest::elf::LoaderView::new(loads).dynamic_segments(dynamics);
    if !loader.dynamic_segment_agrees(dyn_vaddr, dyn_off, dyn_filesz) {
        return Err(ElfReadFailure::Malformed);
    }
    let mut needed_offs: Vec<u64> = Vec::new();
    let mut soname_off: Option<u64> = None;
    let mut strtab_vaddr: Option<u64> = None;
    let mut strsz: Option<u64> = None;
    for chunk in dyn_bytes.chunks_exact(entsize as usize) {
        let (tag, val) = if bits32 {
            (
                u64::from(le_u32(&chunk[0..4])),
                u64::from(le_u32(&chunk[4..8])),
            )
        } else {
            (le_u64(&chunk[0..8]), le_u64(&chunk[8..16]))
        };
        match tag {
            0 => break,
            1 => needed_offs.push(val),
            5 => strtab_vaddr = Some(val),
            10 => strsz = Some(val),
            14 => soname_off = soname_off.or(Some(val)),
            _ => {}
        }
    }
    if needed_offs.is_empty() && soname_off.is_none() {
        return Ok(ElfNeeded {
            needed: Vec::new(),
            soname: None,
        });
    }
    let (Some(strtab_vaddr), Some(strsz)) = (strtab_vaddr, strsz) else {
        return Err(ElfReadFailure::Malformed);
    };
    // The whole `[DT_STRTAB, + DT_STRSZ)` inside one load's file bytes,
    // refused before any strtab read or charge when it is not.
    let Some(strtab_off) = loader.file_offset(strtab_vaddr, strsz) else {
        return Err(ElfReadFailure::Malformed);
    };
    let strtab = reader.read_at(strtab_off, strsz as usize)?;
    let mut needed = Vec::with_capacity(needed_offs.len());
    for off in needed_offs {
        needed.push(extract_name(&strtab, off)?);
    }
    let soname = match soname_off {
        Some(off) => Some(extract_name(&strtab, off)?),
        None => None,
    };
    Ok(ElfNeeded { needed, soname })
}

/// Extract one NUL-terminated name at a string-table offset. Offsets past
/// the table and unterminated tails are malformed; names over 255 bytes
/// void the analysis on their own.
fn extract_name(strtab: &[u8], off: u64) -> Result<Vec<u8>, ElfReadFailure> {
    let off = off as usize;
    if off >= strtab.len() {
        return Err(ElfReadFailure::Malformed);
    }
    let tail = &strtab[off..];
    let end = tail.iter().position(|byte| *byte == 0);
    let Some(end) = end else {
        return Err(ElfReadFailure::Malformed);
    };
    if end > HINT_MAX_NEEDED_NAME_BYTES {
        return Err(ElfReadFailure::NameTooLong);
    }
    Ok(tail[..end].to_vec())
}

#[cfg(test)]
pub(crate) mod fixture;

#[cfg(test)]
#[path = "elf_needed_loader_tests.rs"]
mod loader_tests;

#[cfg(test)]
mod tests;
