//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/promotion/lifecycle.rs

use super::*;

/// The agreement point between the native permit, the CAS receipt and
/// the activation proof: the exact native domain, attachment
/// generation and frozen image the activation binds. `Copy`: values,
/// never authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SelectedActivationBinding {
    pub(super) domain: NativeDomainId,
    pub(super) generation: u64,
    pub(super) image: ImageIdentity,
}

impl SelectedActivationBinding {
    #[cfg_attr(not(test), allow(dead_code))] // STAGED (DR37): read by tests and the native minter.
    pub(crate) fn new(domain: NativeDomainId, generation: u64, image: ImageIdentity) -> Self {
        Self {
            domain,
            generation,
            image,
        }
    }

    /// Read the binding off a live construction permit. The permit's
    /// own `validate` remains the authority; this only projects the
    /// agreed values for receipt/proof matching.
    pub(crate) fn of_permit(permit: &SelectedConstructionPermit) -> Self {
        Self {
            domain: permit.domain(),
            generation: permit.generation(),
            image: permit.image(),
        }
    }

    #[cfg_attr(not(test), allow(dead_code))] // STAGED (DR37): read by tests and the native minter.
    pub(crate) fn domain(self) -> NativeDomainId {
        self.domain
    }

    #[cfg_attr(not(test), allow(dead_code))] // STAGED (DR37): read by tests and the native minter.
    pub(crate) fn generation(self) -> u64 {
        self.generation
    }

    #[cfg_attr(not(test), allow(dead_code))] // STAGED (DR37): read by tests and the native minter.
    pub(crate) fn image(self) -> ImageIdentity {
        self.image
    }
}

/// The native owner's activation receipt: proves the selected
/// `CLOSED -> ACTIVE` CAS ran exactly once for this binding, with
/// readback. Opaque and move-only (no `Clone`, no numeric
/// constructor): only the native [`NativeActivationSource`]
/// implementation mints production receipts; tests script them.
pub(crate) struct NativeCasReceipt {
    pub(super) binding: SelectedActivationBinding,
}

impl NativeCasReceipt {
    /// Production mint, called only by a [`NativeActivationSource`]
    /// implementation immediately after its genuine `CLOSED -> ACTIVE`
    /// CAS with readback. The type cannot name the native-only
    /// caller; the trust chain carries it instead: the resolver
    /// (native-owned) supplies the service's source, so only a
    /// native implementation's receipts reach the proof mint in
    /// production. Test doubles script instead and never run live.
    pub(crate) fn minted(binding: SelectedActivationBinding) -> Self {
        Self { binding }
    }

    pub(crate) fn matches(&self, binding: SelectedActivationBinding) -> bool {
        self.binding == binding
    }

    /// Tests-only receipt: the binding checks run without native maps.
    /// Production construction stays inside the native minter.
    #[cfg(test)]
    pub(crate) fn scripted(binding: SelectedActivationBinding) -> Self {
        Self { binding }
    }
}

impl std::fmt::Debug for NativeCasReceipt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NativeCasReceipt(<retained>)")
    }
}

/// Why the native activation CAS minted nothing. The joint service
/// maps every variant to `PromotionRefusal::ActivationFailed`; the
/// variants stay distinct so native tests pin the state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NativeActivationRefusal {
    /// The state cell was not `CLOSED` (already active, terminal, or
    /// never published): the CAS ran and failed closed. Custody gates
    /// (unbound or exited original) refuse before the CAS through the
    /// same variant: no receipt mints either way.
    NotClosed,
    /// The live native owner disagrees with the expected binding.
    BindingMismatch,
}

/// The exact interface the joint service needs from the native
/// activation minter (D3). The native lane implements this in attach
/// code, where the `SELECTED_DETAILED_STATE` cell lives: exactly one
/// `CLOSED -> ACTIVE` CAS with readback per accepted request, after
/// validation, before install. Failure mints nothing.
pub(crate) trait NativeActivationSource: Send {
    fn activate(
        &mut self,
        session: &Session,
        expected: &SelectedActivationBinding,
    ) -> Result<NativeCasReceipt, NativeActivationRefusal>;

    /// Lane-aware activation for gates that bind the reservation to
    /// the actually delivered prepared child (R2-D2-B): the service
    /// passes the sealed lane it just converted, so the gate can
    /// compare the delivered envelope against its reservation before
    /// the CAS. The default delegates to [`Self::activate`] for
    /// sources that need no delivered-child binding (the native
    /// minter, test stubs).
    fn activate_with_lane(
        &mut self,
        session: &Session,
        expected: &SelectedActivationBinding,
        _lane: &ProvisionalSelectedLane,
    ) -> Result<NativeCasReceipt, NativeActivationRefusal> {
        self.activate(session, expected)
    }
}

/// The native owner's domain-completion proof: Q/drain bounds proved,
/// object-start scrubbed, producer detach really joined. Opaque and
/// move-only: only the native [`NativeCompletionSource`]
/// implementation mints production completions, after genuine
/// disposal; tests script them. Consumed by value by
/// `InventoryCoordinator::retire_joint_domain`, which hands it back
/// with every refusal: the source delivers once, so the driver
/// retains the returned proof across retryable attempts instead of
/// re-polling.
pub(crate) struct SessionNativeCompletion {
    pub(super) domain: NativeDomainId,
}

impl SessionNativeCompletion {
    /// Production mint, called only by a [`NativeCompletionSource`]
    /// implementation after its genuine disposal proof (Q/drain
    /// bounds, object-start scrub, joined producer detach). Same
    /// trust chain as [`NativeCasReceipt::minted`]: only the
    /// native-owned source's completions reach the retire entry in
    /// production.
    pub(crate) fn completed(domain: NativeDomainId) -> Self {
        Self { domain }
    }

    pub(crate) fn domain(&self) -> NativeDomainId {
        self.domain
    }

    /// Tests-only completion: retire-gate checks run without native
    /// disposal. Production construction stays in the native minter.
    #[cfg(test)]
    pub(crate) fn scripted(domain: NativeDomainId) -> Self {
        Self { domain }
    }
}

impl std::fmt::Debug for SessionNativeCompletion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionNativeCompletion(<retained>)")
    }
}

/// The exact interface the joint driver needs from the native
/// completion minter (D4): poll whether one domain's native disposal
/// genuinely completed. `None` means pending (or unknown): the driver
/// holds B and polls again; it never manufactures a completion, never
/// resets history and never recycles a ticket.
pub(crate) trait NativeCompletionSource: Send {
    fn poll_completion(&mut self, domain: NativeDomainId) -> Option<SessionNativeCompletion>;
    /// Accept one wound-down domain's live Session for polled
    /// completion. The driver calls this once per wind-down, after the
    /// terminal sequence drove producer detach; the minter attempts
    /// the genuine mint on each poll and drops the spent Session
    /// after a successful mint. Unknown domains still poll `None`.
    fn note_wound_down(&mut self, domain: NativeDomainId, session: Session);
    /// Take the minter's preserved first mint failure, if any, for
    /// the bounded diagnostic path. Take-once: the driver reports
    /// each failure exactly once while the namespace keeps holding.
    /// Sources without a genuine mint (scripted test doubles) keep
    /// the default `None`.
    fn take_first_failure(&mut self) -> Option<String> {
        None
    }
}

/// Why proof minting refused. Every variant leaves the lane
/// uninstalled and the capacity refunded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProofMintRefusal {
    /// The CAS receipt names another binding than the prepared lane.
    CasMismatch,
}

/// The move-only activation proof: the outstanding request, the exact
/// pair it promotes, the agreed native binding and the consumed CAS
/// receipt. Minted only by [`SelectedActivationProof::mint`] after
/// validation plus a matching native receipt; consumed by value by
/// the coordinator install entry. No `Clone`, no numeric constructor.
pub(crate) struct SelectedActivationProof {
    // STAGED (DR37): the audit link from proof to taken request. No
    // current reader: the single-flight Installing state already
    // holds the request, so no keying is needed. The unification
    // wave records this link in finalizer history at install.
    #[allow(dead_code)]
    pub(super) request: RequestId,
    pub(super) pair: PromotionPair,
    pub(super) binding: SelectedActivationBinding,
    pub(super) cas: NativeCasReceipt,
}

impl SelectedActivationProof {
    /// Mint the proof for a taken request over a prepared lane: the
    /// receipt must name exactly the lane's binding (domain,
    /// generation and image). A foreign, stale or mismatched receipt
    /// refuses with nothing installed.
    pub(crate) fn mint(
        request: &PromotionRequest,
        lane: SelectedActivationBinding,
        cas: NativeCasReceipt,
    ) -> Result<Self, ProofMintRefusal> {
        if !cas.matches(lane) {
            return Err(ProofMintRefusal::CasMismatch);
        }
        Ok(Self {
            request: request.id(),
            pair: PromotionPair::new(request.caller().0, request.provider().0),
            binding: lane,
            cas,
        })
    }

    pub(crate) fn pair(&self) -> PromotionPair {
        self.pair
    }

    /// Whether this proof authorizes installing a lane with this
    /// binding: the minted binding must name the lane, and the
    /// retained receipt must confirm the lane independently. The
    /// install entry calls this before moving anything.
    pub(crate) fn matches_lane(&self, lane: SelectedActivationBinding) -> bool {
        self.binding == lane && self.cas.matches(lane)
    }
}

impl std::fmt::Debug for SelectedActivationProof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SelectedActivationProof")
            .field("request", &self.request)
            .field("pair", &self.pair)
            .finish_non_exhaustive()
    }
}

/// The resolved preparation inputs for one taken request: two subset
/// mints from the same retained sources (`attach` seals the Session
/// attachment and is consumed by the seal; `convert` stays the lane's
/// conversion envelope), the pre-view image baseline, the original
/// custody, the parent scope, the backend selection and the read
/// window. Built by the pair resolver (carry: manifest permission
/// lookup per clicked pair); the driver validates the bundle against
/// the request, then the worker consumes it.
pub(crate) struct PreparationBundle {
    pub(crate) attach: AttestedSubset,
    pub(crate) convert: AttestedSubset,
    pub(crate) baseline: PromotionImageBaseline,
    pub(crate) original: Arc<crate::process::PidPin>,
    pub(crate) parent: Scope,
    pub(crate) backend: BackendSelection,
    pub(crate) window: crate::attach::capture::ReadWindow,
}

impl std::fmt::Debug for PreparationBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PreparationBundle(<retained>)")
    }
}

/// What one preparation produced. `Ready` carries the genuine
/// closed preparation plus the conversion envelope; the sealed
/// conversion (`into_provisional_lane`) runs on the consuming thread,
/// which is tick-safe (pure H0 init plus fast map-read checks) and
/// keeps the one-way handoff intact. `Failed` carries the real
/// retained failure owner, whose cleanup the service polls to a
/// joined receipt. Both variants are `Send` in every build: no H0 and
/// no substituted test I/O cross the worker boundary.
#[allow(clippy::large_enum_variant)] // DR37: single-flight worker handoff, moved once per promotion; sizes are native-owned.
pub(crate) enum PreparationOutcome {
    Ready(PreparedSelectedWork),
    Failed(SelectedPreparationFailure),
}

/// The worker's sealed product: the closed preparation (Session,
/// attachment and permit, no H0 yet) plus the conversion envelope.
/// The consumer converts exactly once via the sanctioned one-way
/// handoff; this type offers no parts, no callbacks and no session
/// access of its own.
pub(crate) struct PreparedSelectedWork {
    pub(super) prepared: PreparedSelectedSession,
    pub(super) convert: AttestedSubset,
}

impl PreparedSelectedWork {
    /// Run the sanctioned one-way conversion into the sealed
    /// provisional lane. A refusal retains its Session in the failure
    /// owner for joined cleanup.
    #[allow(clippy::result_large_err)] // DR37: cold path returning the retained native owner for joined disposal.
    pub(super) fn into_provisional_lane(
        self,
    ) -> Result<ProvisionalSelectedLane, SelectedPreparationFailure> {
        self.prepared.into_provisional_lane(self.convert)
    }
}

impl std::fmt::Debug for PreparationOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ready(_) => f.write_str("PreparationOutcome::Ready(<retained>)"),
            Self::Failed(failure) => f
                .debug_tuple("PreparationOutcome::Failed")
                .field(&failure.semantic_refusal())
                .field(&failure.cleanup_status())
                .finish(),
        }
    }
}

impl PreparationBundle {
    /// Run the real closed preparation on the worker: session start,
    /// bootstrap, identity completion and attachment seal (which
    /// validates the permit against the live owner internally). The
    /// sealed conversion runs consumer-side (see
    /// [`PreparationOutcome`]).
    pub(crate) fn prepare(self) -> PreparationOutcome {
        let convert = self.convert;
        match PreparedSelectedSession::prepare(
            self.attach,
            self.baseline,
            self.original,
            self.parent,
            self.backend,
            self.window,
        ) {
            Ok(prepared) => PreparationOutcome::Ready(PreparedSelectedWork { prepared, convert }),
            Err(failure) => PreparationOutcome::Failed(failure),
        }
    }

    /// The conversion envelope the driver validates against the taken
    /// request before the worker consumes the bundle.
    pub(crate) fn convert_subset(&self) -> &AttestedSubset {
        &self.convert
    }
}
