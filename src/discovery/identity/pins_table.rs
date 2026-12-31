//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/identity.rs

use super::*;

/// Capture-local opened-object identity. It has no stable or serialized meaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PinnedObjectId(pub u32);

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct RawObjectInstance {
    pub(super) mount_namespace: Option<MountNamespaceId>,
    pub(crate) key: ObjectKey,
    pub(super) path: String,
    /// A `--prearm-module` operator alias (packet 6.13). Pre-arm aliases are
    /// operator inputs like manifest aliases (same lifetime: they survive
    /// view retirement, they never come from maps), but they file
    /// separately so `sources` can report the `"prearm"` label. The marker
    /// never participates in identity merges (`ordinary_identity_equal`
    /// compares mapping, held-fd device, pin and digest only).
    pub(super) prearm: bool,
    /// A witness-proven pre-copy-up observation: the kernel witness
    /// proved this scan's trigger range is the lower file, not the
    /// opened upper file. Files separately from the plain observation
    /// for the same key (like `prearm`), so the pair routes by proof;
    /// never participates in identity compares.
    pub(super) pre_copy_up: bool,
}

impl RawObjectInstance {
    /// The module's own file, by the numbers that the scan of its program has.
    #[expect(
        clippy::disallowed_fields,
        reason = "the numbers of a scan, for that scan's own list"
    )]
    pub(super) fn of_module(module: &ScannedModule) -> Option<Self> {
        Self::scanned(module, module.key, &module.path)
    }

    #[expect(
        clippy::disallowed_fields,
        reason = "the numbers of a scan, looked up among those of that scan"
    )]
    pub(super) fn scanned(module: &ScannedModule, key: ObjectKey, path: &str) -> Option<Self> {
        if module.is_read_from_file() {
            return Self::prearm(key, path.into());
        }
        Some(Self {
            mount_namespace: Some(module.mount_namespace),
            key,
            path: normalize_target_path(path)?,
            prearm: false,
            // The proof covers this module's own file only: dependency
            // entries file plain even on a pre-copy-up module.
            pre_copy_up: module.pre_copy_up.is_some() && key == module.key,
        })
    }

    pub(super) fn manifest(key: ObjectKey, path: String) -> Option<Self> {
        Some(Self {
            mount_namespace: None,
            key,
            path: normalize_target_path(&path)?,
            prearm: false,
            pre_copy_up: false,
        })
    }

    pub(super) fn prearm(key: ObjectKey, path: String) -> Option<Self> {
        Some(Self {
            mount_namespace: None,
            key,
            path: normalize_target_path(&path)?,
            prearm: true,
            pre_copy_up: false,
        })
    }
}

pub(crate) fn normalize_target_path(path: &str) -> Option<String> {
    let path = Path::new(path);
    if !path.is_absolute() {
        return None;
    }
    let mut normalized = PathBuf::from("/");
    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            Component::Normal(component) => normalized.push(component),
            Component::Prefix(_) => return None,
        }
    }
    normalized.to_str().map(str::to_string)
}

/// Path spelling is only part of a validated manifest-to-scan relation, never
/// attach identity. Exposed so the orchestrator uses the same normalization as
/// the raw aliases that resolve to `PinnedObjectId`.
pub fn target_paths_equal(left: &str, right: &str) -> bool {
    normalize_target_path(left)
        .zip(normalize_target_path(right))
        .is_some_and(|(left, right)| left == right)
}

pub(super) fn retained_entry_copy_allocation_charge(entry: &Entry) -> Option<usize> {
    [
        Some(&entry.raw.path),
        Some(&entry.path),
        Some(&entry.sha256),
        entry.build_id.as_ref(),
    ]
    .into_iter()
    .flatten()
    .filter(|text| text.capacity() != 0)
    .try_fold(0usize, |bytes, text| {
        bytes
            .checked_add(text.capacity())?
            .checked_add(crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING)
    })
}

/// The content half of one opened identity: inode, size and the digest of the
/// whole file. Two openings of one physical file agree on it, also when its
/// metadata changed between them, so it narrows a cross-store lookup; it never
/// proves sameness on its own.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct PinnedContentKey {
    pub(super) ino: u64,
    pub(super) size: u64,
    pub(super) sha256: String,
}

impl PinnedContentKey {
    pub(super) fn of(entry: &Entry) -> Self {
        let (ino, size, _) = entry.pin.parts();
        Self {
            ino,
            size,
            sha256: entry.sha256.clone(),
        }
    }

    pub(crate) fn ino(&self) -> u64 {
        self.ino
    }
}

/// Capture-private ownership key for causal timing. Numeric pin/module IDs and
/// path spellings are intentionally absent: this is the same complete opened
/// identity used by ordinary pin reconciliation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct PinnedTimingKey {
    pub(super) mapping: MappingFileKey,
    pub(super) fd_dev: u64,
    pub(super) pin: Pin,
    /// Shared: the capture history clones this key for every table of every
    /// process, on each merge.
    pub(super) sha256: Arc<str>,
}

impl PinnedTimingKey {
    /// The maps key half, for key-indexed latches over a full identity.
    pub(crate) fn maps_key(&self) -> ObjectKey {
        object_key(self.mapping)
    }

    /// The whole-file digest half, for evidence notes over a full identity.
    pub(crate) fn sha256(&self) -> &str {
        &self.sha256
    }
}

/// Every object opened, identity-matched, hashed, and pinned by a capture-local ID.
/// Raw mapping keys remain lookup inputs until reconciliation, never attach identity.
/// No read leases are held:
/// `check_unchanged` is a cheap, best-effort check, not a guarantee that the bytes
/// cannot change between the check and Aya's attach.
#[derive(Debug)]
pub struct PinnedObjects {
    pub(super) by_id: BTreeMap<PinnedObjectId, Entry>,
    pub(super) raw_to_id: RawToId,
    pub(super) rejected_keys: BTreeSet<ObjectKey>,
    /// Maps keys whose retained pin a same-file generation rotation
    /// superseded (same kernel file, equal digest, stepped ctime, a
    /// live scan on one side): the pin rotated in place, so the key
    /// stays routable and the attach races on. Carried through absorb
    /// and the conservative copy like the rejected set; the content
    /// comparison covers it (`same_pin_content` compares the sets, so
    /// entry diffs distinguish a superseded state from a merged one).
    /// The engine-side pending set covers candidates that never commit.
    pub(super) superseded_keys: BTreeSet<ObjectKey>,
    /// Transient pin-failure marks per viewing process: refused
    /// observations never reject by themselves, but two views refusing
    /// one key publish ambiguity, and a view filing a key it previously
    /// refused contradicts itself and group-rejects fail-closed.
    pub(super) refused_keys: BTreeSet<(ProcessViewId, ObjectKey)>,
    /// The proven-collision subset of `rejected_keys`: keys under which
    /// two proven entries contradicted (forgery or group rejection at
    /// insert). Only these replay across `absorb`: an unproven
    /// observation never rejects, so it never marks. Absorb replays
    /// marked keys unconditionally and propagates the marker, with
    /// ambiguity riding the same provenance.
    pub(super) proven_collision_keys: BTreeSet<ObjectKey>,
    /// The refused keys proved to be one file with new bytes (`rewritten`),
    /// each with the objects of its old bytes.
    pub(super) rewritten: BTreeMap<ObjectKey, BTreeSet<PinnedObjectId>>,
    /// Keys under which a file waits for its hooks: a changed copy needs a second
    /// look at the programs that have the file from before, or somebody has the
    /// file open for writing. The engine takes them out.
    pub(super) waiting_copies: BTreeSet<ObjectKey>,
    /// Those of them that somebody has open for writing. The engine asks them
    /// until he has closed them.
    pub(super) open_for_writing: BTreeMap<ObjectKey, std::sync::Arc<std::fs::File>>,
    pub(super) ambiguous_keys: BTreeSet<ObjectKey>,
    pub(super) ambiguity_published: BTreeSet<ObjectKey>,
    pub(super) ownership: BTreeMap<ProcessViewId, ViewClaims>,
    pub(super) raw_ownership: BTreeMap<ProcessViewId, ScanCustody>,
    /// Every `(target object, file offset)` the strict bind proved is a
    /// function entry: export agreement or a proven function start for
    /// an uncorroborated entry (see `bind_scanned_modules_strict`).
    /// Corroborated entries record nothing (no proof was evaluated for
    /// them) and the default bind records nothing (it keeps without
    /// proof). Retention re-binds through the strict path consult this
    /// set: a retained offset proven when first bound carries its
    /// proof without re-proof and without a drop, while an offset
    /// that was never proven must prove fresh or refuse with the
    /// named counted gap. Keyed by capture-local ID lineage, so it
    /// travels with the pins through clones; every site that drops an
    /// ID scrubs its pairs, and absorbed incoming proofs are dropped (an
    /// incoming proof must re-prove here). A durable pin fact,
    /// not a derived claim: claim resets never clear it.
    pub(super) proven_targets: BTreeSet<(PinnedObjectId, u64)>,
    pub(super) next_id: u32,
    /// Sticky history, latched by `check_unchanged` the first time any pin
    /// differs: the report's provider-changed evidence. Never the live
    /// identity gate (`check_unchanged` judges the pins as they are now).
    pub(super) changed: std::cell::Cell<bool>,
    /// Membership revision (B2): bumped on every pin-set membership change
    /// (inserts, removals, absorbs, replaces, binds). The run loop's
    /// pin-sweep gate compares it across ticks; a missed bump only delays
    /// the live display (the frame backstop and the terminal sweep carry
    /// correctness), so bumps are conservative, never exact.
    pub(super) revision: u64,
    // Process-local cache fences only, never object/admission/attachment IDs.
    pub(super) copy_source: Option<PinCopyCacheId>,
    pub(super) copy_version: u64,
}

impl Clone for PinnedObjects {
    fn clone(&self) -> Self {
        Self {
            by_id: self.by_id.clone(),
            raw_to_id: self.raw_to_id.clone(),
            rejected_keys: self.rejected_keys.clone(),
            superseded_keys: self.superseded_keys.clone(),
            refused_keys: self.refused_keys.clone(),
            proven_collision_keys: self.proven_collision_keys.clone(),
            rewritten: self.rewritten.clone(),
            waiting_copies: self.waiting_copies.clone(),
            open_for_writing: self.open_for_writing.clone(),
            ambiguous_keys: self.ambiguous_keys.clone(),
            ambiguity_published: self.ambiguity_published.clone(),
            ownership: self.ownership.clone(),
            raw_ownership: self.raw_ownership.clone(),
            proven_targets: self.proven_targets.clone(),
            next_id: self.next_id,
            changed: std::cell::Cell::new(self.changed.get()),
            revision: self.revision,
            copy_source: mint_pin_copy_cache_id(&NEXT_PIN_COPY_SOURCE),
            copy_version: self.copy_version,
        }
    }
}

/// The raw-observation map with a lazily built per-object key index: the
/// sorted, deduplicated keys of every raw filed under each object. Reads go
/// through `Deref`; every mutable access goes through `DerefMut`, which
/// drops the index first, so no mutation path can leave a stale index
/// behind. The next query rebuilds it in one walk. Derived state only:
/// `Debug` and content comparisons see the map alone.
#[derive(Default)]
pub(super) struct RawToId {
    pub(super) map: BTreeMap<RawObjectInstance, PinnedObjectId>,
    pub(super) keys_by_id: std::cell::OnceCell<BTreeMap<PinnedObjectId, Box<[ObjectKey]>>>,
}

impl RawToId {
    /// The sorted, deduplicated keys of every raw filed under `id`; empty
    /// when none is.
    pub(super) fn keys_of(&self, id: PinnedObjectId) -> &[ObjectKey] {
        self.keys_by_id
            .get_or_init(|| {
                #[cfg(test)]
                raw_key_scan_count::bump();
                let mut index: BTreeMap<PinnedObjectId, Vec<ObjectKey>> = BTreeMap::new();
                for (raw, owner) in &self.map {
                    index.entry(*owner).or_default().push(raw.key);
                }
                index
                    .into_iter()
                    .map(|(owner, mut keys)| {
                        keys.sort();
                        keys.dedup();
                        (owner, keys.into_boxed_slice())
                    })
                    .collect()
            })
            .get(&id)
            .map_or(&[], |keys| keys)
    }
}

impl Clone for RawToId {
    fn clone(&self) -> Self {
        Self {
            map: self.map.clone(),
            keys_by_id: self.keys_by_id.clone(),
        }
    }
}

impl PartialEq for RawToId {
    fn eq(&self, other: &Self) -> bool {
        self.map == other.map
    }
}

impl std::fmt::Debug for RawToId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.map.fmt(f)
    }
}

impl std::ops::Deref for RawToId {
    type Target = BTreeMap<RawObjectInstance, PinnedObjectId>;

    fn deref(&self) -> &Self::Target {
        &self.map
    }
}

impl std::ops::DerefMut for RawToId {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.keys_by_id.take();
        &mut self.map
    }
}

impl IntoIterator for RawToId {
    type Item = (RawObjectInstance, PinnedObjectId);
    type IntoIter = std::collections::btree_map::IntoIter<RawObjectInstance, PinnedObjectId>;

    fn into_iter(self) -> Self::IntoIter {
        self.map.into_iter()
    }
}

impl<'a> IntoIterator for &'a RawToId {
    type Item = (&'a RawObjectInstance, &'a PinnedObjectId);
    type IntoIter = std::collections::btree_map::Iter<'a, RawObjectInstance, PinnedObjectId>;

    fn into_iter(self) -> Self::IntoIter {
        self.map.iter()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct PinCopyCacheId(pub(super) std::num::NonZeroU64);

impl std::fmt::Debug for PinCopyCacheId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PinCopyCacheId(<private>)")
    }
}

pub(super) static NEXT_PIN_COPY_SOURCE: AtomicU64 = AtomicU64::new(0);
pub(super) static NEXT_PIN_COPY_SELECTION: AtomicU64 = AtomicU64::new(0);

pub(super) fn mint_pin_copy_cache_id(counter: &AtomicU64) -> Option<PinCopyCacheId> {
    let previous = counter
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |old| {
            old.checked_add(1)
        })
        .ok()?;
    std::num::NonZeroU64::new(previous + 1).map(PinCopyCacheId)
}

/// Test-only held-fd identity recheck faults: a scripted object's next
/// `n` rechecks (`check_unchanged` / `check_object_unchanged`) fail as a
/// failed `fstat` would, before any pin comparison. Scoped to `action`
/// and to the calling thread.
#[cfg(test)]
pub(crate) mod snapshot_test {
    use super::{PinnedContentKey, PinnedObjectId, PinnedObjects};
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    thread_local! {
        static KEYS: RefCell<BTreeMap<PinnedObjectId, PinnedContentKey>> =
            const { RefCell::new(BTreeMap::new()) };
    }

    /// Runs `action` with `copy` as the snapshot of `original`: a btrfs
    /// snapshot has the inode number, the size and the bytes, on another device.
    pub(crate) fn with_snapshot<T>(
        pins: &PinnedObjects,
        original: PinnedObjectId,
        copy: PinnedObjectId,
        action: impl FnOnce() -> T,
    ) -> T {
        struct Restore;
        impl Drop for Restore {
            fn drop(&mut self) {
                KEYS.take();
            }
        }
        let key = pins.content_key(original).expect("a digest");
        KEYS.with_borrow_mut(|keys| keys.insert(copy, key));
        let _restore = Restore;
        action()
    }

    pub(crate) fn key_of(id: PinnedObjectId) -> Option<PinnedContentKey> {
        KEYS.with_borrow(|keys| keys.get(&id).cloned())
    }
}

#[cfg(test)]
pub(crate) mod pin_check_fault_test {
    use super::PinnedObjectId;
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    thread_local! {
        static FAULTS: RefCell<BTreeMap<PinnedObjectId, u32>> = const { RefCell::new(BTreeMap::new()) };
    }

    struct Restore(BTreeMap<PinnedObjectId, u32>);
    impl Drop for Restore {
        fn drop(&mut self) {
            FAULTS.with(|faults| *faults.borrow_mut() = std::mem::take(&mut self.0));
        }
    }

    /// Run `action` with each `(object, n)` failing its next `n` rechecks.
    pub(crate) fn with_faults<T>(
        faults: impl IntoIterator<Item = (PinnedObjectId, u32)>,
        action: impl FnOnce() -> T,
    ) -> T {
        let _restore = Restore(
            FAULTS.with(|slot| slot.replace(faults.into_iter().collect::<BTreeMap<_, _>>())),
        );
        action()
    }

    /// Consumes one scripted failure for `id`, if any remains.
    pub(crate) fn take(id: PinnedObjectId) -> Option<String> {
        FAULTS.with(|faults| {
            let mut faults = faults.borrow_mut();
            let remaining = faults.get_mut(&id)?;
            if *remaining == 0 {
                return None;
            }
            *remaining -= 1;
            Some("fstat failed: injected test fault".to_string())
        })
    }
}
