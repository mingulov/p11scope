//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator/semantics.rs

use super::*;

#[path = "bindings/caller_binding.rs"]
mod caller_binding;

pub(crate) use self::caller_binding::*;

/// Negative-only tombstones of folded callers' images, bounded
/// separately from the live semantic budget: departed callers charge
/// this index, never the binding cap. Each entry is a (domain,
/// task_cookie) pair only — no pidfd, no incarnation, no positive
/// attribution — and it vetoes the other-caller shortcut for its
/// ticket, so a late row for a folded caller barriers instead of
/// disposing. Entries drop when their domain retires; past the cap
/// the refused ticket's domain saturates and its proofs fail closed
/// until that domain's authenticated retirement (see
/// `folded_saturated_domains`). Within a live domain the latch stays
/// sticky: no same-domain drain cut exists.
const MAX_FOLDED_IMAGE_NEGATIVES: usize = MAX_INSTANCES;

/// Accepted semantic bindings: one stable Arc per accepted caller, bounded
/// by H0's binding capacity. Contiguous storage doubles as the tick window:
/// a persistent cursor rotates a fair slice into place, so ticks never
/// service only a fixed prefix.
pub(crate) struct SemanticBindingSet {
    /// Private: a step that changes what a search for absent callers looks at
    /// needs the revision too, and only this file hands out both.
    bindings: Vec<SemanticCallerBinding>,
    pub(super) index: HashMap<CallerId, usize>,
    /// (Domain, image cookie, image exec) to `bindings` positions
    /// (D3): `find_by_image` probes this instead of scanning
    /// `bindings`. Several callers may share one image (retire and
    /// fold tests prove it), so each key holds ALL its positions
    /// and the find reads the smallest — exactly the scan's first
    /// match. Position sets need explicit move maintenance (below),
    /// unlike the stable-caller `index`; the find differential
    /// proves first-match equality on every call in tests.
    by_image: HashMap<(NativeDomainId, u64, u64), BTreeSet<usize>>,
    pub(super) cursor: usize,
    pub(super) limit: usize,
    pub(super) provider_limit: usize,
    /// Monotonic revision of the absence-scan inputs (binding membership,
    /// order, per-binding scope and provider associations). Bumped only
    /// when one of those inputs actually changes — never on a no-op
    /// re-proof — so an Idle episode can tell a real admission from an
    /// unchanged refresh without rescanning. Never authority.
    revision: AbsenceRevision,
    pub(super) refresh_cursor: Option<(CallerId, PinnedObjectId)>,
    /// Registry module-find evaluations during selection (test count).
    #[cfg(test)]
    refresh_find_visits: u64,
    /// Refusal-only history across accepted owner scan / failed scope commit.
    /// A later Detailed exec cannot silently reuse the chosen scan-pinned
    /// incarnation merely because its executable pathname/inode stayed equal.
    pub(super) admission_images: HashMap<CallerId, SemanticAdmissionHistory>,
    /// Negative-only tombstones of folded callers' images (see
    /// [`MAX_FOLDED_IMAGE_NEGATIVES`]).
    pub(super) folded_images: HashSet<(NativeDomainId, u64)>,
    /// Domains whose negative index saturated: a distinct folded
    /// ticket past the cap was refused, so that domain's
    /// other-caller proofs fail closed. Sticky within the live
    /// domain; its authenticated retirement discards both the
    /// domain's entries and its saturation, so a newly bound domain
    /// proves healthy tickets again.
    folded_saturated_domains: HashSet<NativeDomainId>,
    /// Sticky ever-saturated witness for the saturation twin: set
    /// beside [`Self::folded_saturated_domains`] on the first
    /// overflow and never cleared. Enforcement reads the per-domain
    /// set; this bool only pins that saturation happened.
    #[cfg(test)]
    pub(super) folded_images_saturated: bool,
    /// One move-only H0 custody reservation per successful physical successor.
    /// An accepted owner receipt consumes it, including a provider/scope refusal.
    pub(super) successors: HashMap<CallerId, PublishedSemanticSuccessor>,
    /// Accepted receipts that could not retain canonical custody (for example
    /// a divergent H0 Arc or a full history) remain refusal-only for later execs.
    pub(super) refused_successors: HashMap<CallerId, PublishedSemanticSuccessor>,
    /// The installed promotion capacity's storage charge (D5/1D): the
    /// pre-reserved destination collections installed below hold
    /// real allocations, so their lease moves here and lives as
    /// long as they do. Dropping the lease while the storage is
    /// alive would refund live bytes (transient underaccounting);
    /// the install replaces collections before replacing the lease.
    pub(super) install_lease: Option<ResourceLease>,
}

/// Accepted-scan history is negative-only: its image can forbid a later join,
/// and its original Arc can be forwarded through an actual physical handoff.
/// Neither fact grants semantic permission to the successor. A failed initial
/// scope transaction may retain its sealed gap until the normal finalizer.
pub(super) struct SemanticAdmissionHistory {
    pub(super) domain: NativeDomainId,
    pub(super) image: ImageIdentity,
    pub(super) incarnation: u32,
    pub(super) generation: crate::inspect_system::MemberGeneration,
    pub(super) pin: Arc<PidPin>,
    pub(super) initial_scope_cut: bool,
    pub(super) pending_gap: Option<PhysicalSemanticGap>,
}

/// The reason a binding names when its image is already refused in the
/// Joint journal: it stays S1.
pub(crate) const JOINT_IMAGE_REFUSED: &str = "joint_image_refused";

/// JK-18 note: calls already disclosed under `semantic calls unrouted`
/// before the first binding, later proven other callers' (no new loss).
pub(crate) const PRE_BINDING_OTHER_CALLERS: &str =
    "pre-binding unrouted calls resolved to other callers";

impl SemanticBindingSet {
    pub(crate) fn new() -> Self {
        Self {
            bindings: Vec::new(),
            index: HashMap::new(),
            by_image: HashMap::new(),
            cursor: 0,
            limit: MAX_INSTANCES,
            provider_limit: MAX_INSTANCES,
            revision: AbsenceRevision::default(),
            refresh_cursor: None,
            #[cfg(test)]
            refresh_find_visits: 0,
            admission_images: HashMap::new(),
            folded_images: HashSet::new(),
            folded_saturated_domains: HashSet::new(),
            #[cfg(test)]
            folded_images_saturated: false,
            successors: HashMap::new(),
            refused_successors: HashMap::new(),
            install_lease: None,
        }
    }

    /// The current absence-scan revision for Idle invalidation.
    pub(crate) fn absence_revision(&self) -> u64 {
        self.revision.get()
    }

    /// Suspend every binding whose caller is not in `allowed`, and call
    /// `left` for each one whose loss was not told yet.
    pub(in crate::discovery::engine::inventory_coordinator::semantics) fn suspend_other_scopes(
        &mut self,
        allowed: &BTreeSet<CallerId>,
        mut left: impl FnMut(CallerId),
    ) {
        for binding in &mut self.bindings {
            if !binding.scope_loss_told() && !allowed.contains(&binding.caller) {
                binding.suspend_scope(&mut self.revision);
                left(binding.caller);
            }
        }
    }

    /// The loss of a suspended caller is told now.
    pub(in crate::discovery::engine::inventory_coordinator::semantics) fn cut_scope(
        &mut self,
        caller: CallerId,
    ) {
        self.bindings[self.index[&caller]].cut_scope(&mut self.revision);
    }

    /// A binding for one of its steps, with the revision the step raises.
    pub(in crate::discovery::engine::inventory_coordinator::semantics) fn binding_and_revision(
        &mut self,
        caller: CallerId,
    ) -> Option<(&mut SemanticCallerBinding, &mut AbsenceRevision)> {
        let at = *self.index.get(&caller)?;
        Some((&mut self.bindings[at], &mut self.revision))
    }

    /// Install pre-reserved destination storage for a newly promoted
    /// domain (DR37 allocation-free install): the capacity's paid
    /// collections become this set's bindings, index and supported
    /// history, and its storage lease moves into `install_lease`.
    /// The set must be empty: any retained entries (however
    /// domain-keyed) refuse with the capacity unconsumed and the set
    /// untouched, so no other domain's entries are ever dropped by an
    /// install. Successor maps are not swapped (retire clears the old
    /// domain's; other domains' are preserved in place). Zero
    /// allocations: field moves only.
    #[cfg_attr(not(test), allow(dead_code))] // STAGED (DR37): called by install_selected_lane.
    #[allow(clippy::result_large_err)] // DR37: cold path returning the refused capacity for genuine disposal.
    pub(crate) fn install_capacity(
        &mut self,
        capacity: PromotionInstallCapacity,
    ) -> Result<(), PromotionInstallCapacity> {
        if self.bindings.is_empty() && self.index.is_empty() && self.admission_images.is_empty() {
            let (bindings, index, admission_images, storage) = capacity.into_storage();
            // Drop replaced (empty) collections before replacing the
            // lease: live bytes stay accounted until freed.
            self.bindings = bindings;
            self.index = index;
            self.by_image.clear();
            for (at, binding) in self.bindings.iter().enumerate() {
                Self::note_binding_image(&mut self.by_image, binding, at);
            }
            self.admission_images = admission_images;
            self.cursor = 0;
            self.refresh_cursor = None;
            self.install_lease = Some(storage);
            Ok(())
        } else {
            Err(capacity)
        }
    }

    /// Retire one completed domain's entries (DR37 A→B): bindings,
    /// refusal-only history, folded-image tombstones and successor
    /// reservations keyed to the domain are removed; every other
    /// domain's entries are preserved. Returns the removed caller ids
    /// so the coordinator can clear their transient tail markers too.
    /// The index is rebuilt (positions shift) and cursors clamped;
    /// installed storage keeps its lease (the maps stay installed
    /// with holes until the next install replaces them). The
    /// authenticated retirement also discharges the domain's
    /// saturation: its overflow uncertainty is proven drained, so a
    /// newly bound domain proves healthy tickets again. Every other
    /// domain's saturation is preserved.
    #[cfg_attr(not(test), allow(dead_code))] // STAGED (DR37): called by retire_joint_domain.
    pub(crate) fn retire_domain(&mut self, domain: NativeDomainId) -> Vec<CallerId> {
        let mut removed = BTreeSet::new();
        for binding in &self.bindings {
            if binding.domain() == domain {
                removed.insert(binding.caller());
            }
        }
        for (caller, history) in &self.admission_images {
            if history.domain == domain {
                removed.insert(*caller);
            }
        }
        for (caller, successor) in self.successors.iter().chain(&self.refused_successors) {
            if successor.custody.domain == domain {
                removed.insert(*caller);
            }
        }
        if !removed.is_empty() {
            self.bindings.retain(|binding| binding.domain() != domain);
            self.index.clear();
            self.by_image.clear();
            for (at, binding) in self.bindings.iter().enumerate() {
                self.index.insert(binding.caller(), at);
                Self::note_binding_image(&mut self.by_image, binding, at);
            }
            self.admission_images
                .retain(|_, history| history.domain != domain);
            self.successors
                .retain(|_, successor| successor.custody.domain != domain);
            self.refused_successors
                .retain(|_, successor| successor.custody.domain != domain);
            self.cursor = self.cursor.min(self.bindings.len());
            if self
                .refresh_cursor
                .is_some_and(|(caller, _)| removed.contains(&caller))
            {
                self.refresh_cursor = None;
            }
            self.revision.raise();
        }
        // Tombstones drop with their domain even when no live entry
        // names it: a fully folded domain leaves only negatives. The
        // domain's saturation discharges with them: the authenticated
        // retirement proves its overflow uncertainty drained.
        self.folded_images
            .retain(|(folded_domain, _)| *folded_domain != domain);
        self.folded_saturated_domains.remove(&domain);
        removed.into_iter().collect()
    }

    /// Whether a proven-ended caller may release its semantic state at
    /// the fold: no sealed gap still awaits the normal finalizer. A
    /// pending gap pins the row (the fold defers one pass); anything
    /// else about a folded caller is dead state whose removal strands
    /// nothing: handoffs already moved (a held handoff pins the row
    /// through `pending_successors`), successor reservations for a
    /// dead destination refuse late receipts either way, and the gone
    /// adapter record refuses late re-proof on its own.
    pub(crate) fn foldable(&self, caller: CallerId) -> bool {
        self.admission_images
            .get(&caller)
            .is_none_or(|history| history.pending_gap.is_none())
    }

    /// Release one folded caller's semantic binding, accepted-scan
    /// history and successor reservations, so the semantic budget
    /// recycles with the caller slots. Their pidfd custody moves to
    /// the caller's handoff instead of dropping here: no last-owner
    /// close runs inside the per-caller fold loop. A negative-only
    /// (domain, ticket) tombstone survives the release, so a late row
    /// for the forgotten image still barriers instead of taking the
    /// other-caller disposal. Call only after [`Self::foldable`] (a
    /// retained sealed gap must drain first) and after the adapter row
    /// is forgotten (late rows then fail closed on the gone record).
    pub(crate) fn release_folded_caller(&mut self, caller: CallerId, pins: &mut Vec<Arc<PidPin>>) {
        let mut image = None;
        if let Some(at) = self.index.remove(&caller) {
            let last = self.bindings.len() - 1;
            let binding = self.bindings.swap_remove(at);
            image = Some((binding.domain(), binding.image().task_cookie));
            // The removed position leaves its image key; the moved
            // tail (unless it was the removed tail itself) travels
            // from the last position to the hole. Same-key moves
            // stay exact: remove the hole first, then travel.
            // Fail closed: every binding is indexed (all three
            // insert paths maintain it), so a missing key or
            // position is a bug, never a skip.
            let held = binding.image();
            let key = (binding.domain(), held.task_cookie, held.exec_id);
            let positions = self
                .by_image
                .get_mut(&key)
                .expect("every binding is image-indexed");
            assert!(
                positions.remove(&at),
                "the removed position is indexed under its key"
            );
            if positions.is_empty() {
                self.by_image.remove(&key);
            }
            pins.push(binding.pin);
            if let Some(moved) = self.bindings.get(at) {
                self.index.insert(moved.caller(), at);
                let image = moved.image();
                let moved_key = (moved.domain(), image.task_cookie, image.exec_id);
                let positions = self
                    .by_image
                    .get_mut(&moved_key)
                    .expect("every binding is image-indexed");
                assert!(
                    positions.remove(&last),
                    "the moved tail is indexed at its old position"
                );
                positions.insert(at);
            }
            self.cursor = self.cursor.min(self.bindings.len());
            if self.refresh_cursor.is_some_and(|(held, _)| held == caller) {
                self.refresh_cursor = None;
            }
        }
        if let Some(history) = self.admission_images.remove(&caller) {
            image.get_or_insert((history.domain, history.image.task_cookie));
            pins.push(history.pin);
        }
        if let Some(successor) = self.successors.remove(&caller) {
            pins.push(successor.custody.pin);
        }
        if let Some(successor) = self.refused_successors.remove(&caller) {
            pins.push(successor.custody.pin);
        }
        if let Some((domain, cookie)) = image {
            self.remember_folded_image(domain, cookie);
        }
    }

    /// Pidfd custody arcs this caller's release would hand out
    /// (binding, history and successor reservations): the fold's
    /// per-caller member pacing counts them before folding.
    pub(crate) fn fold_pin_count(&self, caller: CallerId) -> usize {
        usize::from(self.index.contains_key(&caller))
            .saturating_add(usize::from(self.admission_images.contains_key(&caller)))
            .saturating_add(usize::from(self.successors.contains_key(&caller)))
            .saturating_add(usize::from(self.refused_successors.contains_key(&caller)))
    }

    /// Test-only: negative-only tombstones of folded callers' images.
    #[cfg(test)]
    pub(crate) fn folded_images_len_for_test(&self) -> usize {
        self.folded_images.len()
    }

    /// Remember one folded caller's ticket as negative-only evidence.
    /// An unknown image (zero cookie) needs no entry: it never proves
    /// another caller. A repeat ticket is already remembered. Past
    /// the cap the refused ticket's domain saturates and its
    /// other-caller proofs fail closed until its authenticated
    /// retirement; every other domain keeps proving from its own
    /// stored tickets.
    fn remember_folded_image(&mut self, domain: NativeDomainId, cookie: u64) {
        if cookie == 0 || self.folded_saturated_domains.contains(&domain) {
            return;
        }
        if self.folded_images.contains(&(domain, cookie)) {
            return;
        }
        if self.folded_images.len() >= MAX_FOLDED_IMAGE_NEGATIVES {
            self.folded_saturated_domains.insert(domain);
            #[cfg(test)]
            {
                self.folded_images_saturated = true;
            }
            return;
        }
        self.folded_images.insert((domain, cookie));
    }

    /// Accepted semantic bindings. The disclosure gap reports how many
    /// bindings existed when calls shed without a route.
    pub(crate) fn len(&self) -> usize {
        self.bindings.len()
    }

    pub(crate) fn get(&self, caller: CallerId) -> Option<&SemanticCallerBinding> {
        self.index.get(&caller).map(|at| &self.bindings[*at])
    }

    /// The binding at one position of the search for absent callers.
    pub(super) fn at(&self, at: usize) -> Option<&SemanticCallerBinding> {
        self.bindings.get(at)
    }

    /// Test-only: how many bindings fit before the storage grows.
    #[cfg(test)]
    pub(super) fn capacity_for_test(&self) -> usize {
        self.bindings.capacity()
    }

    /// The first binding for one Detailed image in `bindings`
    /// order, if accepted. Several callers may share an image; the
    /// index holds every position and the find reads the smallest,
    /// exactly the former scan's first match. One index probe
    /// (D3), never a bindings scan; the test-only differential
    /// proves first-match equality on every call.
    pub(crate) fn find_by_image(
        &self,
        domain: NativeDomainId,
        image: ImageIdentity,
    ) -> Option<&SemanticCallerBinding> {
        let found = self
            .by_image
            .get(&(domain, image.task_cookie, image.exec_id))
            .and_then(|positions| positions.first())
            .and_then(|at| self.bindings.get(*at));
        #[cfg(test)]
        {
            let scanned = self
                .bindings
                .iter()
                .find(|binding| binding.domain() == domain && binding.image() == image);
            debug_assert_eq!(
                found.map(|binding| binding.caller()),
                scanned.map(|binding| binding.caller()),
                "image index matches the scan",
            );
        }
        found
    }

    /// The processes that ran exactly these images, also after a binding
    /// ended, each with the calls counted for its image. One pass over the
    /// history, however many images there are.
    pub(crate) fn callers_of_images(
        &self,
        domain: NativeDomainId,
        mut images: BTreeMap<(u64, u64), u64>,
    ) -> Vec<(CallerId, u64)> {
        let mut found = Vec::new();
        images.retain(|&(task_cookie, exec_id), calls| {
            let image = ImageIdentity {
                task_cookie,
                exec_id,
            };
            let binding = self.find_by_image(domain, image);
            found.extend(binding.map(|binding| (binding.caller(), *calls)));
            binding.is_none()
        });
        if !images.is_empty() {
            for (caller, history) in &self.admission_images {
                let image = (history.image.task_cookie, history.image.exec_id);
                if history.domain == domain
                    && let Some(calls) = images.remove(&image)
                {
                    found.push((*caller, calls));
                }
            }
        }
        found
    }

    /// Whether an unrouted call's record proves a caller other than every
    /// bound Joint caller of its domain, so its lost position need not
    /// barrier their history. Fails closed: an unknown image (zero
    /// cookie), no bindings, a saturated folded-image index for this
    /// domain, any binding, admission history or folded tombstone of
    /// another domain (a different ticket space), or a cookie equal
    /// to any bound, historically admitted or folded image all keep
    /// the barrier. Tickets are per thread group and never reused
    /// within a domain, so a different nonzero cookie of the same
    /// domain is a different process; an exec keeps its cookie and
    /// therefore still matches.
    pub(crate) fn proves_unbound_caller(
        &self,
        domain: NativeDomainId,
        image: ImageIdentity,
    ) -> bool {
        let cookie = image.task_cookie;
        cookie != 0
            && !self.bindings.is_empty()
            && !self.folded_saturated_domains.contains(&domain)
            && self.bindings.iter().all(|binding| {
                binding.domain() == domain
                    && binding.image().task_cookie != 0
                    && binding.image().task_cookie != cookie
            })
            && self
                .admission_images
                .values()
                .all(|history| history.domain == domain && history.image.task_cookie != cookie)
            && self
                .folded_images
                .iter()
                .all(|(folded_domain, folded_cookie)| {
                    *folded_domain == domain && *folded_cookie != cookie
                })
    }

    /// Whether an unrouted call of a journal-refused image proves a
    /// caller that can never hold Joint history, so its lost position
    /// need not barrier the bound Joint callers. A refused image's
    /// birth and attestation refuse permanently, so it never joins
    /// Joint; this covers the refused caller that later binds for S1,
    /// whose own binding and admission history then hold its cookie
    /// and defeat [`Self::proves_unbound_caller`]. Fails closed: the
    /// call's exact image must itself be refused, a saturated
    /// folded-image index for this domain refuses, and every binding
    /// or admission history sharing its cookie must be refused too —
    /// an unrefused same-cookie image (an exec keeps the cookie)
    /// could own the call and keeps the barrier. A folded
    /// same-cookie tombstone also keeps the barrier: the forgotten
    /// image might be an unrefused exec.
    pub(crate) fn proves_refused_other_caller(
        &self,
        domain: NativeDomainId,
        image: ImageIdentity,
        image_refused: impl Fn(ImageIdentity) -> bool,
    ) -> bool {
        let cookie = image.task_cookie;
        cookie != 0
            && !self.bindings.is_empty()
            && !self.folded_saturated_domains.contains(&domain)
            && image_refused(image)
            && self.bindings.iter().all(|binding| {
                binding.domain() == domain
                    && binding.image().task_cookie != 0
                    && (binding.image().task_cookie != cookie || image_refused(binding.image()))
            })
            && self.admission_images.values().all(|history| {
                history.domain == domain
                    && (history.image.task_cookie != cookie || image_refused(history.image))
            })
            && self
                .folded_images
                .iter()
                .all(|(folded_domain, folded_cookie)| {
                    *folded_domain == domain && *folded_cookie != cookie
                })
    }

    /// Whether a bound caller holds this Detailed ticket: proven-image
    /// retention keys on it, so the map never outgrows the binding cap.
    pub(crate) fn has_ticket(&self, domain: NativeDomainId, ticket: u64) -> bool {
        self.bindings
            .iter()
            .any(|binding| binding.domain() == domain && binding.image().task_cookie == ticket)
    }

    #[cfg(test)]
    pub(crate) fn reference_limit(&mut self, limit: usize) {
        self.limit = limit.min(MAX_INSTANCES);
    }

    pub(super) fn provider_count(&self) -> usize {
        self.bindings
            .iter()
            .map(|binding| binding.providers.len)
            .sum()
    }

    #[cfg(test)]
    pub(crate) fn reference_provider_limit(&mut self, limit: usize) {
        self.provider_limit = limit.min(MAX_INSTANCES);
    }

    pub(super) fn insert(
        &mut self,
        binding: SemanticCallerBinding,
    ) -> Result<(), SemanticBindingRefusal> {
        debug_assert!(!self.index.contains_key(&binding.caller));
        if self.bindings.len() >= self.limit {
            return Err(SemanticBindingRefusal::Capacity);
        }
        self.index.insert(binding.caller, self.bindings.len());
        Self::note_binding_image(&mut self.by_image, &binding, self.bindings.len());
        self.bindings.push(binding);
        self.revision.raise();
        Ok(())
    }

    /// Record one binding's (domain, image) key at its `bindings`
    /// position (D3): the single owner of `by_image` inserts
    /// (plain insert, retire rebuild, capacity install). Takes the
    /// map, not the set, so rebuild loops keep their bindings
    /// borrow. Duplicate images share the key's position set; the
    /// find reads the smallest position (first match).
    fn note_binding_image(
        into: &mut HashMap<(NativeDomainId, u64, u64), BTreeSet<usize>>,
        binding: &SemanticCallerBinding,
        at: usize,
    ) {
        let image = binding.image();
        let key = (binding.domain(), image.task_cookie, image.exec_id);
        into.entry(key).or_default().insert(at);
    }

    /// Select the exact H0 Arc already owned by this incarnation, if any.
    /// A known successor or accepted scan never falls back to a fresh Arc on
    /// a domain, generation, or custody mismatch.
    pub(super) fn candidate_custody(
        &self,
        caller: CallerId,
        incarnation: u32,
        generation: &crate::inspect_system::MemberGeneration,
        domain: NativeDomainId,
    ) -> Option<(Option<Arc<PidPin>>, bool)> {
        if self.refused_successors.contains_key(&caller) {
            return None;
        }
        if let Some(successor) = self.successors.get(&caller) {
            let custody = &successor.custody;
            return (successor.matches(incarnation, generation)
                && custody.is_exact()
                && custody.domain == domain
                && custody.pin.still_the_same())
            .then(|| (Some(custody.pin.clone()), true));
        }
        let binding = self.get(caller);
        let history = self.admission_images.get(&caller);
        if let (Some(binding), Some(history)) = (binding, history)
            && (binding.domain != history.domain || !Arc::ptr_eq(&binding.pin, &history.pin))
        {
            return None;
        }
        if let Some(history) = history {
            return (history.incarnation == incarnation
                && &history.generation == generation
                && history.domain == domain
                && history.pin.still_the_same())
            .then(|| (Some(history.pin.clone()), false));
        }
        if let Some(binding) = binding {
            return (binding.domain == domain && binding.pin.still_the_same())
                .then(|| (Some(binding.pin.clone()), false));
        }
        Some((None, false))
    }

    /// Move one canonical H0 lineage into the physical handoff. A middle
    /// incarnation that never scanned forwards its published token; an
    /// accepted-but-refused predecessor uses its retained receipt history.
    pub(in crate::discovery::engine::inventory_coordinator) fn take_handoff(
        &mut self,
        caller: CallerId,
        incarnation: u32,
        generation: &crate::inspect_system::MemberGeneration,
        pending_exact: usize,
    ) -> Option<SemanticHandoffCustody> {
        if let Some(successor) = self
            .successors
            .remove(&caller)
            .or_else(|| self.refused_successors.remove(&caller))
        {
            let matches = successor.matches(incarnation, generation);
            let mut custody = successor.custody;
            if !matches || !custody.pin.still_the_same() {
                custody.refuse(SemanticBindingRefusal::NoLiveCaller);
            }
            return Some(custody);
        }
        let binding = self.get(caller);
        let history = self.admission_images.get(&caller);
        let (domain, pin) = binding
            .map(|binding| (binding.domain, binding.pin.clone()))
            .or_else(|| history.map(|history| (history.domain, history.pin.clone())))?;
        let mut custody = SemanticHandoffCustody {
            origin: caller,
            domain,
            pin,
            refusal: None,
        };
        if let (Some(binding), Some(history)) = (binding, history)
            && (binding.domain != history.domain || !Arc::ptr_eq(&binding.pin, &history.pin))
        {
            custody.refuse(SemanticBindingRefusal::ImageUnproven(
                UnboundReason::ExecAmbiguous,
            ));
        }
        if history.is_some_and(|history| {
            history.incarnation != incarnation || &history.generation != generation
        }) || !custody.pin.still_the_same()
        {
            custody.refuse(SemanticBindingRefusal::NoLiveCaller);
        }
        if custody.is_exact()
            && pending_exact
                + self
                    .successors
                    .values()
                    .filter(|successor| successor.custody.is_exact())
                    .count()
                >= self.limit
        {
            custody.refuse(SemanticBindingRefusal::Capacity);
        }
        Some(custody)
    }

    /// Publish only after the physical retained-custody handoff succeeded.
    /// The destination identity is the actual newly minted or adopted caller.
    pub(in crate::discovery::engine::inventory_coordinator) fn publish_successor(
        &mut self,
        mut custody: SemanticHandoffCustody,
        destination: CallerId,
        pid: u32,
        incarnation: u32,
        generation: crate::inspect_system::MemberGeneration,
        pending_exact: usize,
    ) -> Option<SemanticBindingRefusal> {
        if custody.origin == destination
            || custody.pin.pid() != pid
            || custody.pin.start_time() != generation.start_time
            || !custody.pin.still_the_same()
        {
            custody.refuse(SemanticBindingRefusal::NoLiveCaller);
        }
        if let Some(at) = self.index.get(&destination).copied() {
            let binding = &self.bindings[at];
            if binding.domain != custody.domain || !Arc::ptr_eq(&binding.pin, &custody.pin) {
                self.bindings[at].suspend_scope(&mut self.revision);
                custody.refuse(SemanticBindingRefusal::ImageUnproven(
                    UnboundReason::ExecAmbiguous,
                ));
            }
        }
        if self
            .admission_images
            .get(&destination)
            .is_some_and(|history| {
                history.incarnation != incarnation
                    || history.generation != generation
                    || history.domain != custody.domain
                    || !Arc::ptr_eq(&history.pin, &custody.pin)
            })
            || self.refused_successors.contains_key(&destination)
            || self.successors.contains_key(&destination)
        {
            custody.refuse(SemanticBindingRefusal::ImageUnproven(
                UnboundReason::ExecAmbiguous,
            ));
        }
        if custody.is_exact()
            && pending_exact
                + self
                    .successors
                    .values()
                    .filter(|successor| successor.custody.is_exact())
                    .count()
                >= self.limit
        {
            custody.refuse(SemanticBindingRefusal::Capacity);
        }
        let refusal = custody.refusal;
        self.successors.insert(
            destination,
            PublishedSemanticSuccessor {
                custody,
                incarnation,
                generation,
            },
        );
        refusal
    }

    pub(in crate::discovery::engine::inventory_coordinator) fn release_successor(
        &mut self,
        caller: CallerId,
    ) {
        self.successors.remove(&caller);
        self.refused_successors.remove(&caller);
    }

    pub(in crate::discovery::engine::inventory_coordinator) fn release_unused_successors(
        &mut self,
    ) {
        self.successors.clear();
        self.refused_successors.clear();
    }

    pub(in crate::discovery::engine::inventory_coordinator) fn release_dead_successors(&mut self) {
        self.successors
            .retain(|_, successor| successor.custody.pin.still_the_same());
        self.refused_successors
            .retain(|_, successor| successor.custody.pin.still_the_same());
    }

    /// Tests-only binding insert over the production insert: driver
    /// timing tests bind without the native proof (the bind proof is
    /// pinned by the custody tests); conversion still runs production.
    #[cfg(test)]
    pub(crate) fn insert_for_test(
        &mut self,
        binding: SemanticCallerBinding,
    ) -> Result<(), SemanticBindingRefusal> {
        self.insert(binding)
    }

    /// Up to MAX_PENDING bindings for one tick, from the persistent fair
    /// cursor. Every accepted binding is served in rotation.
    pub(crate) fn bindings_for_tick(&mut self) -> &[SemanticCallerBinding] {
        self.windowed(MAX_PENDING)
    }

    /// The bounded-selection primitive behind `bindings_for_tick`: up to
    /// `limit` bindings from the persistent fair cursor. Tests pin rotation
    /// with small limits; production always passes MAX_PENDING. Rotation is
    /// lazy: each call rotates by the previously consumed window, so every
    /// accepted binding is served in turn. A full-set window is
    /// order-neutral: it serves every binding without rotating storage or
    /// touching the cursor, so re-proof never steals the tick window's turn.
    pub(crate) fn windowed(&mut self, limit: usize) -> &[SemanticCallerBinding] {
        let len = self.bindings.len();
        if len == 0 || limit == 0 {
            return &[];
        }
        let take = limit.min(len);
        if take == len {
            return &self.bindings;
        }
        // A zero rotation reorders nothing: only a real reorder bumps.
        if !self.cursor.is_multiple_of(len) {
            self.bindings.rotate_left(self.cursor % len);
            self.revision.raise();
        }
        self.cursor = take;
        self.index.clear();
        for (at, binding) in self.bindings.iter().enumerate() {
            self.index.insert(binding.caller, at);
        }
        &self.bindings[..take]
    }
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Registry module-find evaluations during selection (test count).
    #[cfg(test)]
    pub(crate) fn semantic_refresh_find_visits(&self) -> u64 {
        self.semantic_bindings.refresh_find_visits
    }

    /// Four exact mapped attested pairs, including every failed refresh.
    /// The four picks share one registry scan through a bounded per-pair
    /// memo (freed per call); picks, cursor and charges match the unshared
    /// scan exactly. The cursor advances per caller/provider, including
    /// failure.
    pub(crate) fn semantic_refresh_attempts(
        &mut self,
        lane: &AttestedSemanticLane,
        eligible: Option<&BTreeSet<CallerId>>,
        mut charge: impl FnMut(usize) -> bool,
    ) -> Vec<SemanticRefreshAttempt> {
        if !charge(5) {
            return Vec::new();
        }
        let mut attempts = Vec::with_capacity(4);
        let mut selected = BTreeSet::new();
        // The registry, subset and edges are immutable for the whole call,
        // so a (record, object) module find resolves identically on every
        // pick. The first pick scans; later picks replay the recorded
        // outcome and its charge pattern instead of re-scanning the
        // registry (four full scans per call at scale). A pair the first
        // pick skipped simply scans live on first reach: still correct.
        let mut find_memo: BTreeMap<(CallerId, PinnedObjectId), (usize, Option<ModuleKey>)> =
            BTreeMap::new();
        for _ in 0..4 {
            let mut next = None;
            let mut wrap = None;
            for record in self.adapter.records().filter(|record| {
                !record.retired
                    && self.adapter.live_id(record.pid) == Some(record.id)
                    && eligible.is_none_or(|eligible| eligible.contains(&record.id))
            }) {
                if !charge(1) {
                    return attempts;
                }
                if !self
                    .registry
                    .edges_of(record.id)
                    .any(|edge| edge.mapping == MappingState::Mapped)
                {
                    continue;
                }
                for (object, slots) in lane.subset().required() {
                    if !charge(1) {
                        return attempts;
                    }
                    let key = (record.id, *object);
                    if selected.contains(&key) {
                        continue;
                    }
                    let Some(slot) = slots.first().copied() else {
                        continue;
                    };
                    let module = if let Some((visits, module)) = find_memo
                        .get(&key)
                        .map(|(visits, module)| (*visits, module.clone()))
                    {
                        // Replay: identical charges, no registry scan.
                        for _ in 0..visits {
                            if !charge(1) {
                                return attempts;
                            }
                        }
                        module
                    } else {
                        let mut exhausted = false;
                        let mut visits = 0;
                        let module = self.registry.modules().find(|module| {
                            visits += 1;
                            #[cfg(test)]
                            {
                                self.semantic_bindings.refresh_find_visits =
                                    self.semantic_bindings.refresh_find_visits.saturating_add(1);
                            }
                            if !charge(1) {
                                exhausted = true;
                                return true;
                            }
                            lane.subset().proves_provider_module(*object, &module.key)
                                && self
                                    .registry
                                    .edge(record.id, module.id)
                                    .is_some_and(|edge| edge.mapping == MappingState::Mapped)
                        });
                        if exhausted {
                            return attempts;
                        }
                        let module = module.map(|module| module.key.clone());
                        find_memo.insert(key, (visits, module.clone()));
                        module
                    };
                    if module.is_none() {
                        continue;
                    }
                    // This catalog selector has no current Session file-slot
                    // proof. Refresh the chosen pair instead of treating an
                    // equal module (or any other bound provider) as that proof.
                    // The persistent pair cursor keeps already-bound A from
                    // starving B, including when a refresh refuses.
                    let item = (
                        key,
                        SemanticRefreshAttempt {
                            caller: record.id,
                            slot,
                            module,
                        },
                    );
                    if self
                        .semantic_bindings
                        .refresh_cursor
                        .is_none_or(|cursor| key > cursor)
                        && next.as_ref().is_none_or(|(old, _)| key < *old)
                    {
                        next = Some(item);
                    } else if wrap.as_ref().is_none_or(|(old, _)| key < *old) {
                        wrap = Some(item);
                    }
                }
            }
            let Some((key, attempt)) = next.or(wrap) else {
                break;
            };
            selected.insert(key);
            self.semantic_bindings.refresh_cursor = Some(key);
            attempts.push(attempt);
        }
        attempts
    }
}
