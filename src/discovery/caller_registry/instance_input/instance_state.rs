//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry/instance_input.rs

use super::*;

pub(in crate::discovery::caller_registry) struct InstanceState {
    pub(super) records: BTreeMap<RegistryInstanceId, InstanceRecord>,
    pub(super) semantics: BTreeMap<RegistryInstanceId, InstanceSemanticRecord>,
    pub(super) by_key: HashMap<InstanceKey, RegistryInstanceId>,
    /// Applied keys by (image cookie, image exec, router) (D3):
    /// the re-offer eviction probes (`registered`, `evict_safe`)
    /// match image plus router without domain or module, so they
    /// probe this per router instead of scanning `by_key`. Each
    /// bucket holds every matching id (distinct keys may share a
    /// triple across domains/modules); maintained exactly with
    /// `by_key` at its insert (with overwrite-replace) and remove.
    pub(super) key_by_image_router:
        HashMap<(u64, u64, crate::discovery::instances::InstanceId), Vec<RegistryInstanceId>>,
    /// Keymeta Task 7 (spec §17.5, INV-2): live instance members
    /// per (caller, module) pair, maintained with `records` on
    /// every insert and remove. Attribution probes this map
    /// directly — one lookup per record — instead of scanning the
    /// registry per batch. Each instance sits in exactly one set.
    pub(super) pairs: BTreeMap<(CallerId, ModuleId), BTreeSet<RegistryInstanceId>>,
    pub(super) next_id: u32,
    pub(super) limit: usize,
    pub(super) occupied: usize,
    pub(super) refused: u64,
    pub(super) semantic_refused: u64,
    pub(super) negatives: Vec<NegativeRecord>,
    /// Scoped index over `negatives`: each normalized scope key
    /// maps to ALL its Vec positions in filing order (deduped
    /// production scopes hold exactly one; odd-filed scopes share
    /// the list). Append-only with the Vec — positions never
    /// shift — maintained solely by `retain_negative` on push
    /// (merges change no position). Guards probe this instead of
    /// scanning: five probes plus a tiny sort, position-ordered
    /// so first-match/last-match/accumulate callers read exactly
    /// what the scan read.
    pub(super) neg_by_scope: HashMap<NegativeScope, Vec<usize>>,
    pub(super) negative_limit: usize,
    pub(super) negative_refused: u64,
    pub(super) negative_exhausted: bool,
    pub(super) identity_exhausted: bool,
    /// Whether a journal producer is linked for this lane, latched from
    /// the lane's drain producers on the Joint birth path. Only a linked
    /// lane installs key-operation (Joint) feeds. OD33/R-50: production
    /// v0.5.0 is never linked; test fixtures model the linked 0.6.0 world
    /// unless a test latches unlinked.
    pub(super) journal_linked: bool,
    /// Whether the lane already disclosed its unlinked journal: the
    /// `joint_journal_unavailable` gap records once per lane, however
    /// many births arrive.
    pub(super) journal_unavailable_disclosed: bool,
    /// Grants routed to S1Only by the unlinked backstop: stray installs
    /// that reached registration despite the Births guard. Exact even
    /// though the disclosure stays one gap.
    pub(super) joint_backstop_routed: u64,
    /// Per-caller calls refused before application for an unproven or
    /// unbound instance: the fourth q2 conservation term (R-59). Gap
    /// rows cannot serve this count — one refused-instance row mixes
    /// per-call pushes with registration pushes — so refused calls
    /// count here, exactly once each, at the pre-`api_returns`
    /// returns of `apply_instance_call`. Read only by the
    /// conservation check; no report output carries it.
    pub(super) instance_calls_refused: BTreeMap<CallerId, u64>,
    /// Calls the rows count, by the domain that saw them: one for every
    /// step of a row's `api_returns`, also after the row was folded.
    pub(super) calls_counted: HashMap<NativeDomainId, u64>,
    /// The same refused-call count for folded departed callers: the
    /// fold moves each row here and drops the per-caller entry, so
    /// the conservation sum stays exact without one entry per folded
    /// caller. Added wherever `instance_calls_refused` is summed.
    pub(super) folded_instance_calls_refused: u64,
    /// The departed feeds' H9 counters and final authority, folded
    /// by `take_instance_for_fold` and read wherever the live
    /// `stagings` array feeds the key projection, so a retirement
    /// never hides proved rows or erases named loss counts.
    pub(super) folded_joint: FoldedJointEvidence,
    /// Callers with at least one refused instance registration: a
    /// registration refused for cause (identity, capacity, ...)
    /// leaves no instance, so without this mark the terminal
    /// never-admitted count would mislabel the caller as a timing
    /// miss. Set at every registration-refusal return of
    /// `apply_instance` and at the staged-registration conversion
    /// refusal; read only by the terminal refused-admission count.
    /// Bounded by the caller population: marks name admitted
    /// callers only, one entry each.
    pub(super) registration_refused_callers: BTreeSet<CallerId>,
    /// First birth-registration `Capacity` arm plus the table sizes
    /// then (diagnostics only; set once, never authority).
    pub(super) first_birth_capacity: Option<BirthCapacityLatch>,
    /// Latest held-row `Capacity` blocker (diagnostics only; never
    /// authority): the upgrade-block reason stashed by the fits arm
    /// when a held row refuses with every birth arm closed. The
    /// coordinator rows each distinct value once (see
    /// [`crate::discovery::caller_registry::CallerRegistry::take_held_capacity_blocker_if_new`]).
    pub(super) held_capacity_blocker: Option<String>,
    /// Last held-row blocker already rowed (distinct-value bound).
    pub(super) held_capacity_blocker_rowed: Option<String>,
    /// No-evict reasons already rowed (distinct-value bound;
    /// diagnostics only, never authority): why birth re-offers
    /// neither evicted nor reminted.
    pub(super) evict_unsafe_rowed: BTreeSet<String>,
    /// Test-only instance-table visit meter: rows examined by
    /// instance-map iterations (records, semantics, indexes,
    /// negatives) on any path. Same upper-bound rule as
    /// [`CallerRegistry::test_registry_visits`]; helpers live on
    /// [`CallerRegistry`] (this struct has no impl block). Never
    /// authority; production builds compile it out.
    #[cfg(test)]
    pub(in crate::discovery::caller_registry) test_instance_visits: std::cell::Cell<usize>,
}

impl Default for InstanceState {
    fn default() -> Self {
        Self {
            records: BTreeMap::new(),
            semantics: BTreeMap::new(),
            by_key: HashMap::new(),
            key_by_image_router: HashMap::new(),
            pairs: BTreeMap::new(),
            next_id: 0,
            limit: MAX_REGISTRY_INSTANCES,
            occupied: 0,
            refused: 0,
            semantic_refused: 0,
            negatives: Vec::new(),
            neg_by_scope: HashMap::new(),
            negative_limit: MAX_INSTANCE_NEGATIVE_SCOPES,
            negative_refused: 0,
            negative_exhausted: false,
            identity_exhausted: false,
            // OD33/R-50: production v0.5.0 links the object-journal
            // producer into no BPF flavor, so production lanes start
            // unlinked. Test fixtures start linked (the 0.6.0 world the
            // Joint suites exercise); the Births guard re-latches from
            // the lane's producers every quantum, and tests latch
            // unlinked explicitly.
            journal_linked: cfg!(test),
            journal_unavailable_disclosed: false,
            joint_backstop_routed: 0,
            instance_calls_refused: BTreeMap::new(),
            calls_counted: HashMap::new(),
            folded_instance_calls_refused: 0,
            folded_joint: FoldedJointEvidence::default(),
            registration_refused_callers: BTreeSet::new(),
            first_birth_capacity: None,
            held_capacity_blocker: None,
            held_capacity_blocker_rowed: None,
            evict_unsafe_rowed: BTreeSet::new(),
            #[cfg(test)]
            test_instance_visits: std::cell::Cell::new(0),
        }
    }
}

/// Resumable cursor for stranded staged disposal across retained
/// feeds: visits each feed once plus each staged head and link walk
/// within a shared leaf budget. The registry holds it while the
/// machine defers collection and gap disclosure until disposal
/// completes. Feeds are walked live by identity order (no snapshot
/// scan); `done_upto` bounds the next visit exclusively.
pub(crate) struct StagedDisposalCursor {
    pub(super) done_upto: Option<RegistryInstanceId>,
    pub(super) current: Option<(
        RegistryInstanceId,
        crate::semantics_key_use::FeedDisposalCursor,
    )>,
}

/// Gap subject for an instance fold deferred while a staged disposal
/// drains: the fold would mutate the association fallback under the
/// disposal's budgeted cursors and drop its preserved reducer.
pub(crate) const FOLD_DEFERRED_DISPOSAL_SUBJECT: &str = "fold deferred: staged disposal in flight";

/// Gap reason for a disposal-deferred fold: constant, so every
/// deferral of one instance folds into its row's repeats.
pub(crate) const FOLD_DEFERRED_DISPOSAL_REASON: &str = "the retired instance and its staged feeds remain in inventory while a void disposal drains; the fold retries after the disposal";

/// Gap subject for a staged disposal that lost its instance
/// mid-disposal: the record was removed while its feed's cursor (with
/// its preserved reducer) was in flight.
pub(crate) const STAGED_DISPOSAL_INSTANCE_LOST_SUBJECT: &str =
    "staged disposal instance retired mid-disposal";

/// Gap reason for a mid-disposal instance loss: constant, so every
/// loss folds into repeats. The cursor's already-disposed preserved
/// unknown-key rows vanish with it; the remaining staged heads (if
/// any) disposed synchronously at removal.
pub(crate) const STAGED_DISPOSAL_INSTANCE_LOST_REASON: &str = "the instance under disposal was removed before its staged calls disposed; its preserved unknown-key rows are lost";

/// Gap subject for a staged disposal abandoned for exit: the exit
/// hold's bounded drain could not finish it, so the remainder is
/// dropped with a counted gap instead of deferring folds forever.
pub(crate) const STAGED_DISPOSAL_ABANDONED_SUBJECT: &str = "staged disposal abandoned for exit";

/// Gap reason for an exit-abandoned disposal: constant, so every
/// abandon folds into repeats. The undisposed calls' completions
/// are lost; the void's own history loss discloses beside it.
pub(crate) const STAGED_DISPOSAL_ABANDONED_REASON: &str = "the exit hold stopped a void disposal before it disposed every staged call; the remaining calls' preserved completions are lost";
