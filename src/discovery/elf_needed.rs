//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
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
use scopekit_heldfile::open_regular;
use scopekit_identity::{KernelExeId, Stamp, StatFileId};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

mod dependency_walk;
pub(crate) use scopekit_elf::{ElfNeeded, ElfReadFailure};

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

/// Row A scan sink: learn one scanned view's executable: the numbers the
/// kernel records for it, and its path, while its generation pin holds. The
/// readlink and the open run inside the same `run_while_same` bracket as the
/// scan's own exe read, so a reused PID fails the bracket instead of teaching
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
        let file = open_regular(&path).ok()?;
        Some((file, path))
    });
    if let Ok(Some((file, path))) = learned
        && let Some(id) = state.kernel_id(&file)
    {
        state.learn_scan_path(id, &path);
    }
}

/// Row B: one object's names, charged to the per-analysis budget and to what
/// is left of the per-capture one. A span that would pass either is refused
/// before it is read.
pub(crate) fn read_elf_needed(
    file: &File,
    charge: &mut u64,
    capture_base: u64,
) -> Result<ElfNeeded, ElfReadFailure> {
    scopekit_elf::read_needed_names(file, HINT_MAX_NEEDED_NAME_BYTES, &mut |bytes| {
        *charge = charge.saturating_add(bytes);
        *charge <= HINT_MAX_BYTES_PER_ANALYSIS
            && capture_base.saturating_add(*charge) <= HINT_MAX_BYTES_PER_CAPTURE
    })
}

/// One watched provider the Row B name test matches against: the pinned
/// path plus its SONAME bytes, or the path basename when no SONAME is
/// known. Snapshot at attach; SONAMEs and basenames are stable across
/// file replacement, so the name test cannot go stale. The kernel's
/// numbers re-verify the pinned path on every reopen, so an edge followed
/// into a replaced file voids instead of misreading; without them the
/// provider is name-tested only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WatchedProvider {
    pub path: PathBuf,
    pub soname: Vec<u8>,
    pub id: Option<KernelExeId>,
}

/// A pending exe identity: seeded from an EXEC record, consumed at most
/// once by a later unmatched exit, in timestamp order. PID-keyed with
/// timestamp-ordered consume-once: Detailed seeding requires the
/// producer ticket, aggregate seeding (7.10b) does not, and consumption
/// requires the stash timestamp to precede the exit timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StashedExe {
    id: KernelExeId,
    exec_ts_ns: u64,
}

/// One dependency object whose parsed content supports a cached
/// verdict: its recorded identity plus the state it had inside its
/// stability bracket. A cache hit must reproduce every one exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DepProof {
    id: KernelExeId,
    state: FileState,
}

/// An opened file's stamp, plus its modification time for a filesystem that
/// moves that and not the change time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileState {
    stamp: Stamp,
    mtime: (i64, i64),
}

/// A cached per-executable verdict with the state a hit must reproduce
/// exactly: the same kernel numbers and an unchanged [`FileState`], so an
/// in-place modification never serves stale.
/// Transitive verdicts also carry every intermediate dependency
/// state, the candidate count each resolution chose from, and the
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
    state: FileState,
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

fn state_of(file: &File) -> std::io::Result<FileState> {
    let reading = scopekit_identity::file::reading::read_open_file(file)?;
    Ok(FileState {
        stamp: reading.stamp(),
        mtime: reading.mtime(),
    })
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
    path_cache: BTreeMap<KernelExeId, PathBuf>,
    /// The kernel's numbers of each opened file, asked once per state of the
    /// file: asking maps a page of it.
    kernel_ids: BTreeMap<Stamp, KernelExeId>,
    /// The one file each pair of kernel numbers was seen for, `None` once a
    /// second file had the same pair.
    kernel_id_files: BTreeMap<KernelExeId, Option<StatFileId>>,
    verdicts: BTreeMap<KernelExeId, VerdictEntry>,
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

    /// The kernel's numbers of a file opened by its path. Comparing them with
    /// the recorded pair is the same-file proof; the path alone never is.
    /// Files of two btrfs subvolumes can share a pair, and a record of it does
    /// not say which of them ran: from the second file on it is `None` for both.
    pub(crate) fn kernel_id(&mut self, file: &File) -> Option<KernelExeId> {
        let reading = scopekit_identity::file::reading::read_open_file(file).ok()?;
        let stamp = reading.stamp();
        let id = match self.kernel_ids.get(&stamp) {
            Some(known) => *known,
            None => {
                let id = crate::discovery::unbound_exe::kernel_id_of_open_file(file)?;
                if self.kernel_ids.len() < HINT_MAX_PATH_CACHE_ENTRIES {
                    self.kernel_ids.insert(stamp, id);
                }
                id
            }
        };
        self.only_file_of(id, reading.identity()).then_some(id)
    }

    /// Whether `file` is the only one seen with these kernel numbers. A full
    /// table cannot tell and answers no.
    fn only_file_of(&mut self, id: KernelExeId, file: StatFileId) -> bool {
        if let Some(seen) = self.kernel_id_files.get_mut(&id) {
            if *seen != Some(file) {
                *seen = None;
            }
            return seen.is_some();
        }
        let room = self.kernel_id_files.len() < HINT_MAX_PATH_CACHE_ENTRIES;
        if room {
            self.kernel_id_files.insert(id, Some(file));
        }
        room
    }

    /// Row A: learn one `(dev, ino)` → path pair from a live scan. First
    /// learned wins (bind-mounted aliases reopen the same file, and the
    /// reopen verify decides); inode 0 and a full cache retain nothing.
    /// Disabled captures learn nothing: the cache is extensive-mode
    /// scratch, and a wrong early learn would shadow a later right one.
    pub(crate) fn learn_scan_path(&mut self, id: KernelExeId, path: &Path) {
        if !self.enabled {
            return;
        }
        if id.ino() == 0 || self.path_cache.contains_key(&id) {
            return;
        }
        if self.path_cache.len() >= HINT_MAX_PATH_CACHE_ENTRIES {
            return;
        }
        self.path_cache.insert(id, path.to_path_buf());
    }

    /// Row B: snapshot every pinned object as a watched provider: the
    /// observer-openable attach path, the SONAME parsed from the pinned
    /// handle, and the kernel's numbers for reopen verification.
    /// Degrades gracefully, never fails the capture: an unopenable path
    /// becomes empty (never a resolve candidate, still name-tested when
    /// a SONAME parsed), an unreadable handle has no numbers and an
    /// empty SONAME (basename-tested only, never resolvable). Snapshot
    /// spans charge the capture byte budget like any examined spans.
    pub(crate) fn snapshot_watched(&mut self, pinned: &PinnedObjects) {
        let ids: Vec<_> = pinned.pinned().map(|summary| summary.id).collect();
        let mut watched = Vec::with_capacity(ids.len());
        for id in ids {
            let path = pinned.attach_path_for(id).unwrap_or_default();
            let (id, soname) = match pinned.file_for(id) {
                Some(file) => {
                    let id = self.kernel_id(&file);
                    let mut charge = 0u64;
                    let soname = read_elf_needed(&file, &mut charge, self.capture_bytes_charged)
                        .map(|parsed| parsed.soname.unwrap_or_default())
                        .unwrap_or_default();
                    self.capture_bytes_charged = self.capture_bytes_charged.saturating_add(charge);
                    (id, soname)
                }
                None => (None, Vec::new()),
            };
            watched.push(WatchedProvider { path, soname, id });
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
                id: KernelExeId::from_record(record.pointers[0], record.pointers[1]),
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
}

#[cfg(test)]
pub(crate) mod fixture;

#[cfg(test)]
#[path = "elf_needed_loader_tests.rs"]
mod loader_tests;

#[cfg(test)]
mod tests;
