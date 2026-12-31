//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/identity.rs

use super::*;
use std::sync::atomic::AtomicBool;

#[derive(Debug, Clone)]
pub(super) struct Entry {
    pub(super) raw: RawObjectInstance,
    pub(super) mapping: MappingFileKey,
    /// The held fd's own `st_dev` at pin time. The mapping device is the
    /// mount-table device (one per Btrfs mount for every subvolume), while
    /// this is the subvolume's anonymous device: snapshot twins share the
    /// mapping, pin and digest but never this.
    pub(super) fd_dev: u64,
    pub(super) file: TableHandle,
    pub(super) kernel: KernelKey,
    /// The metadata the bytes were read under. Whether the file is still
    /// that one is for `proof` to say.
    pub(super) pin: Pin,
    pub(super) proof: FileProof,
    /// Last `CLOCK_MONOTONIC` instant a held-fd check proved this object
    /// unchanged, starting at the pin-time bracket verification. Feeds the
    /// `pinned_object_changed` bracket's `last_ok_ns` (packet 6.13).
    pub(super) last_ok_ns: std::cell::Cell<Option<u64>>,
    /// Sticky: a per-object check saw this object change. Latches the
    /// `PinnedObjects` global flag with it, so changed-byte refusal keeps
    /// precedence whatever checked first.
    pub(super) changed: std::cell::Cell<bool>,
    /// `CLOCK_MONOTONIC` instant of the first detecting check, set once
    /// with `changed`. Feeds the bracket's `detected_ns`.
    pub(super) detected_ns: std::cell::Cell<Option<u64>>,
    /// Calibrated through this opened file, while its pin was unchanged.
    /// Keeping the proof avoids mapping a watched file in the observer again.
    pub(super) mapped: Option<MappedFile>,
    pub(super) path: String,
    pub(super) sha256: String,
    pub(super) build_id: Option<String>,
    pub(super) abi: ElfAbi,
    /// The object's own `.dynsym` `STT_FUNC` definitions of standard
    /// PKCS#11 names, `(name, file offset)`, from the hashed bytes at
    /// executable offsets only: export linkage's witness
    /// (`scan::export_agreement`). IFUNC names are absent — their
    /// offset names the resolver — so every entry for one digest
    /// carries the same list.
    pub(super) exports: Arc<[(String, u64)]>,
    /// File offsets of proven function entries (every `STT_FUNC`
    /// definition plus every `.eh_frame_hdr` FDE start resolving
    /// through an executable segment), sorted and deduplicated, read
    /// from the bytes that were hashed. The strict bind's
    /// target-safety witness for uncorroborated entries.
    pub(super) function_starts: Arc<[u64]>,
    /// A 3.x interface getter name appears among the object's dynamic
    /// symbols in any symbol type, including non-definitions absent from
    /// `exports`. Refuses the legacy-prefix proof.
    pub(super) getter_present: bool,
    /// Sticky: the exports walk skipped a symbol, so `exports` may be
    /// incomplete. Refuses the legacy-prefix proof.
    pub(super) witness_fault: bool,
    /// Whether this object was opened through overlayfs: another path may lead
    /// to the same file of a shared layer.
    pub(super) overlay: bool,
    /// A witness-proven pre-copy-up observation (copied from the raw it
    /// filed under): the kernel witness proved the scan's trigger range
    /// is this lower file. Pairs with the plain observation for the same
    /// key; never participates in identity compares.
    pub(super) pre_copy_up: bool,
    /// Every name of a file that has several for one kernel file.
    pub(super) names: Names,
    /// Sticky: the pin-time self-mapping probe could not decide how the
    /// kernel renders this overlay fd in maps (budget spent, mmap or maps
    /// read failed). The fd key stays primary and the summary carries
    /// [`PROBED_MAPS_UNPROVEN_NOTE`], so a caller the rendering would have
    /// bound never stays unbound silently.
    pub(super) probed_maps_unproven: bool,
    /// How the kernel renders this exact held fd in `/proc` maps when that
    /// differs from the fd's own key (pre-6.8 overlayfs split), proved by
    /// the shared self-mapping probe at pin time. `None` whenever the
    /// rendering agrees or is inconclusive. Carried on the entry — never
    /// as a second manifest raw — so the one-manifest-raw-per-path
    /// invariant behind `id_for_path` is preserved.
    pub(super) probed_maps_key: Option<ObjectKey>,
}

/// Every [`Entry`] field except the filed handle, plus the prove-time
/// stamps filing routes on. The pin worker proves these, the handle
/// table files the handle, and [`Entry::from_held`] joins them.
pub(crate) struct EntryMeta {
    pub(crate) raw: RawObjectInstance,
    pub(crate) mapping: MappingFileKey,
    pub(crate) fd_dev: u64,
    pub(crate) kernel: KernelKey,
    pub(crate) pin: Pin,
    pub(crate) mapped: Option<MappedFile>,
    pub(crate) path: String,
    pub(crate) sha256: String,
    pub(crate) build_id: Option<String>,
    pub(crate) abi: ElfAbi,
    pub(crate) exports: Arc<[(String, u64)]>,
    pub(crate) function_starts: Arc<[u64]>,
    pub(crate) getter_present: bool,
    pub(crate) witness_fault: bool,
    pub(crate) overlay: bool,
    pub(crate) pre_copy_up: bool,
    pub(crate) probed_maps_unproven: bool,
    pub(crate) probed_maps_key: Option<ObjectKey>,
    pub(crate) verified_ns: Option<u64>,
    /// `stat_names_the_bytes` at prove time.
    pub(crate) unique: bool,
}

/// The pin worker's output: an owned proven file plus its proof meta,
/// never an [`Entry`]. Filing turns it into a [`Held`] (a table row,
/// or a test-only row-less hold) and [`Entry::from_held`] builds the
/// entry.
pub(crate) struct ProvedEntry {
    pub(crate) file: std::fs::File,
    pub(crate) meta: EntryMeta,
}

impl Entry {
    /// The file that somebody has open for writing, if its hooks would be in it.
    pub(super) fn is_being_written(&self) -> Option<Arc<std::fs::File>> {
        let (file, on_overlay) = self.kernel.below().to_guard(self.file.arc());
        let mut files = [Some(file), on_overlay].into_iter().flatten();
        files
            .find(|file| p11scope_providers::guard::is_being_written(file))
            .cloned()
    }
}

impl ProvedEntry {
    /// Notes where the file lies below its overlay, by the table of mounts that it
    /// was opened with. `process` is the one it was opened for, if that is known.
    pub(super) fn with_mounts(self, mounts: Option<&str>, process: Option<u32>) -> Self {
        if let Some(mounts) = mounts.filter(|_| self.meta.overlay) {
            let below = self.meta.kernel.below();
            below.note_mounts(&self.file, mounts, process);
        }
        self
    }

    /// Prove one opened file: the old `Entry::new` body, minus the
    /// handle wrap. Identity proof unchanged: fstat device, overlay
    /// witness, digest and exports from the inspected bytes.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn prove(
        file: std::fs::File,
        pin: Pin,
        path: String,
        inspected: &InspectedObject,
        raw: RawObjectInstance,
        mapping: MappingFileKey,
        mapped: Option<MappedFile>,
        verified_ns: Option<u64>,
    ) -> Result<Self, String> {
        #[cfg(test)]
        provider_metadata_read_test::metadata_read();
        let fd_dev = file
            .metadata()
            .map_err(|error| format!("fstat failed: {error}"))?
            .dev();
        let unique = stat_names_the_bytes(&file);
        let overlay = is_on(&file, OVERLAYFS_SUPER_MAGIC)?;
        Ok(Self {
            meta: EntryMeta {
                kernel: KernelKey::of(&file),
                overlay,
                pre_copy_up: raw.pre_copy_up,
                probed_maps_unproven: false,
                probed_maps_key: None,
                raw,
                mapping,
                fd_dev,
                pin,
                mapped,
                path,
                // `inspect_file` always records a whole-file digest.
                sha256: inspected.identity.sha256.clone().unwrap_or_default(),
                build_id: match inspected.identity.kind {
                    IdentityKind::GnuBuildId => inspected.identity.value.clone(),
                    _ => None,
                },
                abi: inspected.abi,
                // Attach authority requires PF_X: only executable
                // offsets prove entries, so a data-segment export or
                // start can never satisfy export agreement or the
                // function-start proof below. Scan evidence keeps its
                // full visibility (snapshot exports stay ungated) and
                // pre-arm keeps its own proved/non-executable split;
                // only the pin's proof lists are executable-gated. The
                // witness list holds FUNC definitions only: an IFUNC
                // offset names its resolver and never corroborates.
                exports: inspected
                    .definition_exports
                    .iter()
                    .filter(|(_, offset)| inspected.contains_executable_offset(*offset))
                    .cloned()
                    .collect::<Vec<_>>()
                    .into(),
                function_starts: inspected
                    .function_starts
                    .iter()
                    .copied()
                    .filter(|offset| inspected.contains_executable_offset(*offset))
                    .collect::<Vec<_>>()
                    .into(),
                getter_present: inspected.getter_present,
                witness_fault: inspected.witness_fault,
                verified_ns,
                unique,
            },
            file,
        })
    }

    /// A proven pin over `file` for table unit tests: the real pin and
    /// device, scripted maps key/digest/mapped proof, unique inodes.
    #[cfg(test)]
    pub(crate) fn for_test(
        file: std::fs::File,
        maps: ObjectKey,
        sha256: &str,
        mapped: Option<MappedFile>,
    ) -> Self {
        let metadata = file.metadata().unwrap();
        let raw = RawObjectInstance {
            mount_namespace: None,
            key: maps,
            path: format!("/test/{}", metadata.ino()),
            prearm: false,
            pre_copy_up: false,
        };
        Self {
            meta: EntryMeta {
                raw,
                mapping: MappingFileKey {
                    mount_id: 0,
                    device_major: u64::from(libc::major(metadata.dev())),
                    device_minor: u64::from(libc::minor(metadata.dev())),
                    inode: metadata.ino(),
                },
                fd_dev: metadata.dev(),
                kernel: KernelKey::default(),
                pin: pin_of(&file).unwrap(),
                mapped,
                path: format!("/test/{}", metadata.ino()),
                sha256: sha256.into(),
                build_id: None,
                abi: ElfAbi::Lp64,
                exports: Arc::from(Vec::new()),
                function_starts: Arc::from(Vec::new()),
                getter_present: false,
                witness_fault: false,
                overlay: false,
                pre_copy_up: false,
                probed_maps_unproven: false,
                probed_maps_key: None,
                verified_ns: None,
                unique: true,
            },
            file,
        }
    }

    /// Script non-unique inodes (the nonce path).
    #[cfg(test)]
    pub(crate) fn with_unique(mut self, unique: bool) -> Self {
        self.meta.unique = unique;
        self
    }
}

/// The exact, bounded pin subset retained by private Inventory activation.
/// Cloning one entry preserves its complete canonical identity and opened file;
/// it does not clone discovery ownership graphs or reopen a pathname.
#[derive(Debug)]
pub(crate) struct RetainedInventoryTarget {
    pub(super) entry: Entry,
    pub(super) changed: std::cell::Cell<bool>,
    /// Where hooks were set for this owner, as long as it lives.
    hook: HookFile,
    /// Shared by all owners of this target.
    end: Arc<TargetEnd>,
}

/// What one owner of a target has to know of the others.
#[derive(Debug, Default)]
struct TargetEnd {
    /// One of them was told that the file is not the proven one any more.
    lost: AtomicBool,
    /// New hooks take the place of those set through this target.
    ended: AtomicBool,
}

/// A collection's finite snapshot of already-retained attach targets. Every
/// proof owns the original file Arc; it neither reopens nor duplicates an fd.
/// The key is fstat-to-fstat only, never a maps device or pathname.
#[derive(Debug, Default)]
pub(crate) struct RetainedMappedIdentities {
    pub(super) files: BTreeMap<StatFileId, RetainedMappedIdentity>,
    /// The targets themselves, by the file that the kernel shows for a
    /// mapping of each. Only those whose numbers name one file.
    held: BTreeMap<StatFileId, Entry>,
}

#[derive(Debug)]
pub(super) struct RetainedMappedIdentity {
    pub(super) file: TableHandle,
    pub(super) pin: Pin,
    pub(super) mapped: MappedFile,
}

impl RetainedMappedIdentities {
    pub(crate) fn from_targets<'a>(
        targets: impl IntoIterator<Item = &'a RetainedInventoryTarget>,
    ) -> Self {
        let mut result = Self::default();
        for target in targets {
            let entry = &target.entry;
            if target.changed.get() {
                continue;
            }
            if let Some(mapped) = entry.mapped_as_one_file() {
                result
                    .held
                    .entry(mapped.identity)
                    .or_insert_with(|| entry.clone());
            }
            let Some(mapped) = entry.reusable_mapped_file() else {
                continue;
            };
            let Ok(metadata) = entry.file.metadata() else {
                continue;
            };
            result
                .files
                .entry(StatFileId::from_metadata(&metadata))
                .or_insert_with(|| RetainedMappedIdentity {
                    file: entry.file.clone(),
                    pin: entry.proof.accepted(),
                    mapped,
                });
        }
        result
    }

    /// The held file of a mapping whose path is gone, as after an update of
    /// the package: programs that run go on with the old file. `mapped` is
    /// what the scan proved for the mapping. The held file cannot be another
    /// one under the same number, because it is open.
    pub(super) fn held_entry(
        &self,
        raw: &RawObjectInstance,
        mapped: Option<StatFileId>,
    ) -> Option<Entry> {
        if raw.pre_copy_up || !scopekit_identity::file::guard::path_is_deleted_marker(&raw.path) {
            return None;
        }
        let mut entry = self.held.get(&mapped?)?.clone();
        entry.raw = raw.clone();
        Some(entry)
    }

    pub(crate) fn identity_for(&self, file: &std::fs::File) -> Option<MappedFile> {
        let metadata = file.metadata().ok()?;
        let held = self.files.get(&StatFileId::from_metadata(&metadata))?;
        // The held fd prevents inode/device reuse; both it and the freshly
        // opened file must still match the calibrated metadata. Changed or
        // unmatched files go through the normal probe and hash checks.
        (pin_from_metadata(&metadata) == held.pin
            && pin_of(&held.file).is_ok_and(|current| current == held.pin))
        .then_some(held.mapped)
    }
}

impl RetainedInventoryTarget {
    /// From here on the file is in use, so its identity is fixed now: what
    /// activates the hooks later reads no file for it.
    pub(super) fn of(entry: Entry) -> Self {
        entry.known_as();
        Self {
            hook: HookFile::of(&entry),
            entry,
            changed: std::cell::Cell::new(false),
            end: Arc::default(),
        }
    }

    /// Extra owned allocations made by `share`, without performing the copy
    /// or exposing identity words. Entry's raw path and display path are two
    /// independently cloned strings. File/export Arc clones share their
    /// existing backing; their inline holders are charged by the caller.
    pub(crate) fn retained_copy_allocation_charge(&self) -> Option<usize> {
        retained_entry_copy_allocation_charge(&self.entry)
    }

    /// A second owner of this retained object: the same opened file (one
    /// shared `Arc`, no reopen, no new descriptor), the same canonical
    /// identity, and the sticky changed evidence observed so far. The
    /// capture facade holds these so its links never borrow the attach set.
    pub(crate) fn share(&self) -> Self {
        Self {
            entry: self.entry.clone(),
            changed: std::cell::Cell::new(self.changed.get()),
            hook: self.hook.clone(),
            end: self.end.clone(),
        }
    }

    pub(crate) fn retirement_lease(&self) -> Arc<std::fs::File> {
        // The retirement worker needs only custody of the already-open file.
        // Identity and sticky mutation checks stay with the main target owner.
        self.hook.file().clone()
    }

    pub(crate) fn abi(&self) -> ElfAbi {
        self.entry.abi
    }

    pub(crate) fn attach_path(&self) -> PathBuf {
        self.hook.path()
    }

    pub(crate) fn hook_file(&self) -> &HookFile {
        &self.hook
    }

    /// An owner whose hooks are set through the file as it can be used now: a
    /// container may have changed its copy since this one was made.
    pub(crate) fn renewed(&self) -> Self {
        Self {
            hook: HookFile::of(&self.entry),
            ..self.share()
        }
    }

    /// The names of the file, to tell whether another target is on the same one.
    pub(crate) fn names(&self) -> &Names {
        &self.entry.names
    }

    /// The shared answer of `FileProof`, with independent sticky evidence of
    /// a change after the discovery owner has released its copy.
    pub(crate) fn file_answer(&self) -> Result<FileAnswer, String> {
        self.latched(self.entry.ask())
    }

    /// The same with a step of at most `time`; none when that is zero.
    pub(crate) fn file_answer_for(&self, time: std::time::Duration) -> Result<FileAnswer, String> {
        self.latched(self.entry.ask_for(time))
    }

    /// The same, waiting for a file that is being read again until `deadline`.
    pub(crate) fn file_answer_until(
        &self,
        deadline: std::time::Instant,
    ) -> Result<FileAnswer, String> {
        self.latched(self.entry.ask_until(deadline))
    }

    /// The same with a short wait, enough for a file of usual size: for a hook
    /// that is to be placed now.
    pub(crate) fn file_answer_soon(&self) -> Result<FileAnswer, String> {
        self.file_answer_until(crate::clock::now() + SOON)
    }

    fn latched(&self, answer: Result<FileAnswer, String>) -> Result<FileAnswer, String> {
        if self.changed.get() || self.has_ended() {
            return Ok(FileAnswer::Changed);
        }
        self.changed.set(answer == Ok(FileAnswer::Changed));
        if !matches!(answer, Ok(FileAnswer::Proven | FileAnswer::Reading)) {
            self.end.lost.store(true, Ordering::Relaxed);
        }
        answer
    }

    /// Whether an owner was told that the file is not the proven one any more.
    /// It leaves out all later calls, also when the file is as before again or
    /// gets another name. This asks nothing.
    pub(crate) fn is_lost(&self) -> bool {
        self.end.lost.load(Ordering::Relaxed)
    }

    /// The file gets new hooks. No owner is told again that it is proven, or
    /// calls would be counted through the old hooks, too.
    pub(crate) fn end(&self) {
        self.end.ended.store(true, Ordering::Relaxed);
    }

    /// Whether its hooks were given up for new ones, for good.
    pub(crate) fn has_ended(&self) -> bool {
        self.end.ended.load(Ordering::Relaxed)
    }

    /// Whether the hooks left before anybody wrote: all calls that they counted
    /// are of this file, also when it is a changed one now.
    pub(crate) fn all_calls_count(&self) -> bool {
        self.entry.names.all_calls_count()
    }

    /// Whether the calls that the hooks counted until now are of the known bytes.
    pub(crate) fn answer_for_calls(&self, time: std::time::Duration) -> Result<FileAnswer, String> {
        let answer = self.file_answer_for(time)?;
        let all = self.all_calls_count();
        Ok(if all { FileAnswer::Proven } else { answer })
    }

    /// What the hooks of the file are good for.
    pub(crate) fn hooks(&self) -> Hooks {
        if self.has_ended() {
            Hooks::Ended
        } else if self.is_lost() || self.entry.names.have_no_hooks() {
            Hooks::Stopped
        } else {
            Hooks::Count
        }
    }

    /// Whether the hooks have to leave the file. Its bytes are read again for at
    /// most `time`, where nobody knows them.
    pub(crate) fn hooks_leave(&self, time: std::time::Duration) -> bool {
        hooks_leave(self.entry.answer_for_hooks(time), self.hooks())
    }

    /// Whether the file is as it was when its bytes were read, by any of its
    /// names. Reads nothing.
    pub(crate) fn stands(&self) -> bool {
        self.entry.standing().stands()
    }

    /// Whether the file is proven now: false also while it is read again.
    pub(crate) fn check_unchanged(&self) -> Result<bool, String> {
        Ok(self.file_answer()? == FileAnswer::Proven)
    }

    /// The opened file that [`Self::check_unchanged`] speaks about, and the
    /// canonical digest. Callers retain ABI/pin checks.
    pub(crate) fn borrowed_file_and_digest(&self) -> (Arc<std::fs::File>, &str) {
        (self.entry.standing_file().arc().clone(), &self.entry.sha256)
    }

    /// The raw mapping key this object was first retained under.
    pub(crate) fn object_key(&self) -> ObjectKey {
        self.entry.raw.key
    }

    /// Whether this device and inode name the held file: the key it is filed under, or the
    /// one the kernel showed for it in `/proc` maps when it was opened. The
    /// two differ on overlayfs before Linux 6.8, and an object that is filed
    /// under the first can be filed under the second after it was retained.
    /// The same question as [`PinnedObjects::object_matches_key`].
    pub(crate) fn matches_key(&self, dev: (u64, u64), ino: u64) -> bool {
        self.entry.is_named_by(&BTreeSet::from([ObjectKey {
            device: Device {
                major: dev.0,
                minor: dev.1,
            },
            inode: ino,
        }]))
    }

    /// The retained pathname, for messages only.
    #[cfg(test)]
    pub(crate) fn path(&self) -> &str {
        &self.entry.path
    }

    /// The one identity of the file, as [`PinnedSummary::identity`].
    pub(crate) fn identity(&self) -> KernelFileIdentity {
        self.entry.identity()
    }

    pub(crate) fn sha256(&self) -> &str {
        &self.entry.sha256
    }

    pub(crate) fn content_key(&self) -> PinnedContentKey {
        PinnedContentKey::of(&self.entry)
    }

    /// Whether `id` in a later, separately built pin store is this retained
    /// object with the same bytes. An owner that saw them change knows only
    /// what was read before that. Numeric IDs and raw keys are never compared.
    pub(crate) fn same_object_as(&self, pins: &PinnedObjects, id: PinnedObjectId) -> bool {
        let before = |current| !self.changed.get() || self.entry.is_opened_like(current);
        self.relation_to(pins, id) == Relation::Same && pins.by_id.get(&id).is_some_and(before)
    }

    /// What `id` in a later pin store is to this file.
    pub(crate) fn relation_to(&self, pins: &PinnedObjects, id: PinnedObjectId) -> Relation {
        let current = pins.by_id.get(&id);
        current.map_or(Relation::Other, |it| Relation::between(&self.entry, it))
    }

    /// Whether a scan proved that this file lies below a changed copy.
    pub(crate) fn is_below_a_copy(&self) -> bool {
        self.entry.pre_copy_up
    }

    pub(crate) fn note_below_a_copy(&mut self) {
        self.entry.pre_copy_up = true;
    }

    /// The same for the file of `id`. An object that is not pinned says nothing.
    pub(crate) fn sameness_in(&self, pins: &PinnedObjects, id: PinnedObjectId) -> Sameness {
        let other = pins.by_id.get(&id);
        other.map_or(Sameness::CannotTell, |other| self.entry.sameness(other))
    }
}

/// The pin-time note an overlay provider pin carries when the self-mapping
/// probe could not decide how the kernel renders its held fd in maps: the
/// fd key stays primary, and callers the rendering would have bound may
/// stay unbound. One value, so every such pin discloses identically.
pub(crate) const PROBED_MAPS_UNPROVEN_NOTE: &str =
    "provider's maps rendering unproven; callers mapping it may stay unbound";

/// What a pinned object is, for the `discovery[]` report.
#[derive(Debug, Clone, Copy)]
pub struct PinnedSummary<'a> {
    pub id: PinnedObjectId,
    pub(super) entry: &'a Entry,
    pub key: ObjectKey,
    /// For scan-sourced objects this is the *target's* path: it is namespace-relative
    /// and the observer cannot open it. Attach through `attach_path_for` instead.
    pub path: &'a str,
    pub sha256: &'a str,
    pub build_id: Option<&'a str>,
    /// Always "mountinfo": incomparable identities are refused rather than downgraded.
    pub identity_source: &'static str,
    /// Reserved for bounded diagnostic context; ordinary comparable pins have none.
    pub note: Option<&'a str>,
    /// A witness-proven pre-copy-up observation: pairs with the plain
    /// observation for the same key instead of colliding with it.
    pub pre_copy_up: bool,
}

impl PinnedSummary<'_> {
    /// The one identity of the file. It is given out here: it stays from now on,
    /// so read it where it is used, and not for every pin.
    pub fn identity(&self) -> KernelFileIdentity {
        self.entry.identity()
    }
}

/// Display identity for an unjoined learned-note key: the one live pin
/// filing it (its path, digest and build id render on the row), or the
/// structured reason the row carries no file details.
#[derive(Debug, Clone, Copy)]
pub(crate) enum NoteRepresentation<'a> {
    /// Exactly one live pin files the note key; show its details.
    Detailed(PinnedSummary<'a>),
    /// Several live pins file the note key; details withheld, never
    /// misattributed.
    Ambiguous,
    /// No live pin files the note key; details absent, never invented.
    Unpinned,
}

/// Claims retained per accepted process view. Vectors deliberately preserve duplicate
/// claims: two tables or views may rely on the same pin/target independently.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ViewClaims {
    pub tables: Vec<PinnedObjectId>,
    pub targets: Vec<(PinnedObjectId, u64)>,
    pub pins: Vec<PinnedObjectId>,
}

impl ViewClaims {
    pub(super) fn remap(&mut self, ids: &BTreeMap<PinnedObjectId, PinnedObjectId>) {
        for id in self.tables.iter_mut().chain(&mut self.pins) {
            if let Some(mapped) = ids.get(id) {
                *id = *mapped;
            }
        }
        for (id, _) in &mut self.targets {
            if let Some(mapped) = ids.get(id) {
                *id = *mapped;
            }
        }
    }

    pub(super) fn remove(&mut self, ids: &BTreeSet<PinnedObjectId>) {
        self.tables.retain(|id| !ids.contains(id));
        self.targets.retain(|(id, _)| !ids.contains(id));
        self.pins.retain(|id| !ids.contains(id));
    }
}

/// A scanned process view after every raw object reference was reconciled to an opened,
/// comparable, hashed capture-local object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconciledModule {
    pub scanned: ScannedModule,
    pub object: PinnedObjectId,
    /// Parallel to `scanned.tables[*].entries`.
    pub entry_objects: Vec<Vec<PinnedObjectId>>,
    /// Parallel to `scanned.tables[*].entries`: whether the binder
    /// verified this retained entry as a genuine cross-object getter
    /// forward (see `forwarded_bootstrap_verified`). Only the two bind
    /// paths set it; any other producer leaves it false, so the
    /// standard-layout core's forward exemption admits only forwards
    /// the binder actually proved.
    pub forward_verified: Vec<Vec<bool>>,
    /// The module object's own standard-name `STT_FUNC` definitions, from
    /// its pinned inspection: the export-linkage witness for its tables.
    pub exports: Arc<[(String, u64)]>,
    /// A 3.x interface getter name appears among the module object's
    /// dynamic symbols in any symbol type, including non-definitions
    /// absent from `exports`. Refuses the legacy-prefix proof.
    pub getter_present: bool,
    /// Sticky: the exports walk skipped a symbol, so `exports` may be
    /// incomplete. Refuses the legacy-prefix proof.
    pub witness_fault: bool,
}

impl ReconciledModule {
    /// Every object this module needs to stay bound: its provider
    /// object plus every bound entry target (an entry may land in a
    /// dependency the module only forwards to). Depth one is complete:
    /// entry targets are pins, and binding resolves targets to
    /// identities without recursing into further modules.
    /// View-removal keep sets are built from this over riding modules,
    /// so provider objects and entry targets can never split again.
    pub(crate) fn required_objects(&self) -> impl Iterator<Item = PinnedObjectId> + '_ {
        std::iter::once(self.object).chain(self.entry_objects.iter().flatten().copied())
    }
}

/// Which process generation proved one view's scan custody. The single
/// owner of the fresh-versus-carried distinction: resolution and the
/// per-view proof fence read this tag, never ownership-claim presence
/// (synthetic and replace-preserved custody legitimately exists without
/// claims, while a carried view's custody outlives its claims).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum CustodyGeneration {
    /// Proven by the view's current, live generation (or filed as proof
    /// by a fixture): fresh proof for that view, and a fence that keeps
    /// every other view from riding it.
    #[default]
    Fresh,
    /// Kept only as carry evidence for pins that outlive their view's
    /// generation. Never fresh proof and never a fence: only a carried
    /// (unauthorized) bind of the same view may resolve through it.
    Carried(CarryCause),
}

/// Why a view's scan custody stopped being fresh proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CarryCause {
    /// The generation retired with carried pins (the proof it retired on).
    Retired(RetirementProof),
    /// The candidate rebuild denied the view claims (carried, dropped or
    /// unknown views): its rows ride as carry, not as a live generation.
    ClaimsDenied,
}

/// One view's scan custody: the raws its scans proved plus the generation
/// that proved them. Reads go through `Deref`; every mutation is a named
/// operation, so a carried set can never silently gain fresh rows (filing
/// fresh proof into a carried set starts a new generation) and a fresh set
/// becomes carried only through [`Self::carry`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ScanCustody {
    pub(super) raws: BTreeSet<RawObjectInstance>,
    pub(super) generation: CustodyGeneration,
}

impl std::ops::Deref for ScanCustody {
    type Target = BTreeSet<RawObjectInstance>;

    fn deref(&self) -> &Self::Target {
        &self.raws
    }
}

impl<'a> IntoIterator for &'a ScanCustody {
    type Item = &'a RawObjectInstance;
    type IntoIter = std::collections::btree_set::Iter<'a, RawObjectInstance>;

    fn into_iter(self) -> Self::IntoIter {
        self.raws.iter()
    }
}

impl ScanCustody {
    /// An empty custody of `generation` (the conservative copy's output
    /// slot: rows copy one at a time under the same tag).
    pub(super) fn empty(generation: CustodyGeneration) -> Self {
        Self {
            raws: BTreeSet::new(),
            generation,
        }
    }

    pub(crate) fn generation(&self) -> CustodyGeneration {
        self.generation
    }

    pub(crate) fn is_fresh(&self) -> bool {
        self.generation == CustodyGeneration::Fresh
    }

    /// Files one freshly proven raw. A carried set belongs to a previous
    /// generation of this numeric ID: its rows are discarded first, so
    /// carry evidence never becomes fresh proof by sharing a set.
    pub(super) fn file_fresh(&mut self, raw: RawObjectInstance) {
        if !self.is_fresh() {
            self.raws.clear();
            self.generation = CustodyGeneration::Fresh;
        }
        self.raws.insert(raw);
    }

    /// Restores rows this same set held before (replace keeps a view's
    /// preserved rows): they rejoin under the set's current generation
    /// only when that generation is the one they came from.
    pub(super) fn restore(
        &mut self,
        generation: CustodyGeneration,
        raws: BTreeSet<RawObjectInstance>,
    ) {
        self.merge(ScanCustody { raws, generation });
    }

    /// Merges another set of the same view. Same generation: union. Mixed
    /// generations: the fresh rows win and the carried rows (a superseded
    /// generation of the numeric ID) are dropped, so carry never promotes.
    pub(super) fn merge(&mut self, other: ScanCustody) {
        if other.raws.is_empty() {
            return;
        }
        if self.raws.is_empty() {
            *self = other;
            return;
        }
        match (self.is_fresh(), other.is_fresh()) {
            (true, false) => {}
            (false, true) => *self = other,
            _ => self.raws.extend(other.raws),
        }
    }

    /// Ends this set's fresh standing: the rows stay only as carry
    /// evidence for `cause`. An already carried set keeps its first cause.
    pub(super) fn carry(&mut self, cause: CarryCause) {
        if self.is_fresh() {
            self.generation = CustodyGeneration::Carried(cause);
        }
    }

    pub(super) fn retain(&mut self, keep: impl FnMut(&RawObjectInstance) -> bool) {
        self.raws.retain(keep);
    }

    pub(super) fn remove(&mut self, raw: &RawObjectInstance) -> bool {
        self.raws.remove(raw)
    }

    /// Copies one row into the conservative copy's output slot, which was
    /// created with the source set's generation.
    pub(super) fn copy_row(&mut self, raw: RawObjectInstance) {
        self.raws.insert(raw);
    }
}

/// Pinned entries split off by [`PinnedObjects::retain_only`]. They own
/// their opened files, so dropping them can close an fd: hand them to
/// the pass reclaim, never drop them on the main loop.
#[derive(Debug)]
pub(crate) struct DisplacedPins(pub(super) Vec<Entry>);

impl DisplacedPins {
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The displaced objects' paths, sorted (test witness).
    #[cfg(test)]
    pub(crate) fn paths_for_test(&self) -> Vec<String> {
        let mut paths: Vec<String> = self.0.iter().map(|entry| entry.path.clone()).collect();
        paths.sort();
        paths
    }
}
