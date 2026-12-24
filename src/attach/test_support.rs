//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach.rs

use super::*;

#[cfg(test)]
pub(crate) fn raise_fault_test_cell(cell: &std::sync::atomic::AtomicU64) -> Result<u64> {
    instance::raise_fault_cell(cell)
}

#[cfg(test)]
pub(crate) fn semantic_receipt_readback_test(
    policy: CapturePolicy,
    descriptors: Result<Vec<SlotSemantics>>,
) -> std::result::Result<(), crate::semantic_capture::CurrentReceiptRefusal> {
    semantic_receipt_readback(policy, descriptors)
}

#[cfg(test)]
pub(crate) fn semantic_receipt_query_refusal_test(
    error: image_query::ImageQueryRefusal,
) -> crate::semantic_capture::CurrentReceiptRefusal {
    semantic_receipt_query_refusal(error)
}

/// The identity maps of an object with no owned child, for one process.
pub(crate) fn prepare_unowned_identity(ebpf: &mut Ebpf, pid: NonZeroU32) -> Result<()> {
    prepare_identity(ebpf, &Scope::Pid(pid.get()), None, LOADER_GATE_BUILD)
}

/// Prepares identity maps for the unowned, PID-scoped ABI qualification example.
///
/// This grants no owned-child root-seed authority; production capture retains
/// that authority internally.
#[doc(hidden)]
pub fn prepare_qualification_identity(object: aya::Ebpf, pid: NonZeroU32) -> Result<aya::Ebpf> {
    crate::bpf_maps::prepare_example_identity(object, pid)
}

/// Test-only seal over fixture-built maps through the same validation:
/// host tests seal their successful-attachment evidence here (and via
/// `seal_test_attachment`). Fenced from production, which seals
/// through `seal_attached_subset_native` with a native mint. The
/// sealed receipt is the successful-attachment evidence birth
/// observation requires.
#[cfg(test)]
pub(crate) fn seal_attached_subset_with(
    subset: crate::inventory_semantics::AttestedSubset,
    domain: crate::attach::capture::NativeDomainId,
    policy: CapturePolicy,
    descriptors: Result<Vec<SlotSemantics>>,
    retained: &BTreeMap<u32, RetainedStaticTarget>,
    owned_sides: &BTreeSet<StaticEndpoint>,
    watched: impl Fn(PinnedObjectId) -> Option<crate::discovery::identity::RetainedInventoryTarget>,
) -> std::result::Result<AttachedSemanticSet, crate::inventory_semantics::SemanticRefusal> {
    let mut attached = AttachedSemanticSet {
        domain,
        subset,
        generation: 0,
        // The test seal models the linked 0.6.0 world, so the Joint
        // suites keep exercising birth-to-grant mapping.
        journal_linked: true,
    };
    // Seal time: no downgrade could have committed before the seal.
    attached.validate_with(
        domain,
        policy,
        descriptors,
        retained,
        owned_sides,
        watched,
        &BTreeSet::new(),
    )?;
    // Only a successful sealing mints: the generation always names a
    // complete validated endpoint set, never a refused one. One-based
    // like the production attach-cell mint: a first sealing minting 0
    // would stamp a real closure's rows with the unstamped value the
    // late-attach fallback reads as predates-closure. Exhaustion
    // refuses like the failed native mint.
    attached.generation = ATTACHMENT_GENERATION
        .fetch_add(1, Ordering::SeqCst)
        .checked_add(1)
        .ok_or(crate::inventory_semantics::SemanticRefusal::Attachment(
            crate::inventory_semantics::AttachmentSite::SealMint,
        ))?;
    Ok(attached)
}

/// Test-only sealed attachment over a fixture subset: actual attach
/// scheduling and retention through the Session seams; only link I/O
/// is scripted. Birth observation tests seal their
/// successful-attachment evidence here.
#[cfg(test)]
pub(crate) fn seal_test_attachment(
    subset: crate::inventory_semantics::AttestedSubset,
    domain: crate::attach::capture::NativeDomainId,
    pins: &crate::discovery::identity::PinnedObjects,
) -> AttachedSemanticSet {
    let outcome = attach_targets_with(
        subset.plan().slots.as_slice(),
        CapturePolicy::Allowlisted,
        false,
        |slot| Ok(subset.pins().abi_for(slot.object).unwrap()),
        |_, _, _| Ok(()),
        |_| Some(1),
    )
    .unwrap();
    let targets = subset
        .plan()
        .slots
        .iter()
        .map(|slot| {
            (
                slot.index,
                (
                    subset.pins().attach_path_for(slot.object).unwrap(),
                    subset.pins().abi_for(slot.object).unwrap(),
                ),
            )
        })
        .collect();
    let mut retained = BTreeMap::new();
    retain_from_successful(
        &mut retained,
        &subset.plan().slots,
        &targets,
        &outcome.successful,
    );
    seal_attached_subset_with(
        subset,
        domain,
        CapturePolicy::Allowlisted,
        Ok(crate::kinds::DESCRIPTORS.to_vec()),
        &retained,
        &outcome.successful,
        |id| pins.retain_inventory_target(id).ok(),
    )
    .expect("fixture attachment seals")
}

/// Closure-change fixture: consume the SAME retained envelope, rerun the
/// normal successful test sealing/validate_with path, then mint its next
/// generation. No pathname reopen or bare generation setter is involved.
#[cfg(test)]
pub(crate) fn reseal_test_attachment(
    attached: AttachedSemanticSet,
    pins: &crate::discovery::identity::PinnedObjects,
) -> AttachedSemanticSet {
    let AttachedSemanticSet { domain, subset, .. } = attached;
    seal_test_attachment(subset, domain, pins)
}

/// Whether the embedded Detailed object carries stubbed attribute capture.
/// Entry capture is inlined, so the rule proves its scalar reader is called,
/// and identifies the return adapter exactly, without confusing its closure
/// with its body. Panics on missing, ambiguous or half-wired evidence.
/// One copy of the rule: this delegates to the production probe.
#[cfg(test)]
pub(crate) fn embedded_object_is_stubbed() -> bool {
    let parsed =
        aya_obj::Object::parse(crate::EBPF_OBJECT).expect("embedded Detailed object parses");
    embedded_object_capture_is_stubbed(parsed)
}

/// Test-only entry lookup: one copy of the rule, panicking where the
/// production probe refuses.
#[cfg(test)]
pub(super) fn embedded_object_capture_entry(parsed: aya_obj::Object) -> (aya_obj::Function, u32) {
    probed_capture_entry(parsed).expect("embedded Detailed bytes must probe")
}

/// Test-only reachability walk: one copy of the rule, panicking where
/// the production probe refuses.
#[cfg(test)]
pub(super) fn embedded_entry_reaches_reader(entry: &aya_obj::Function, reader_id: u32) -> bool {
    probed_entry_reaches_reader(entry, reader_id).expect("embedded Detailed bytes must probe")
}

/// Test-only stub rule: one copy of the rule, panicking where the
/// production probe refuses.
#[cfg(test)]
pub(super) fn embedded_object_capture_is_stubbed(parsed: aya_obj::Object) -> bool {
    probed_capture_is_stubbed(parsed).expect("embedded Detailed bytes must probe")
}

/// Test seam: hold a planted flavor (or probe error) on this thread while
/// the guard lives. The injection is per thread (the pidns test-seam
/// shape), so a test sees it on its own thread only and no other test is
/// affected. The previous value restores on drop, also on a panic; nested
/// holders compose.
#[cfg(test)]
pub(crate) struct FlavorOverrideGuard {
    pub(super) previous: Option<Result<EmbeddedFlavor, FlavorProbeError>>,
}

#[cfg(test)]
impl Drop for FlavorOverrideGuard {
    fn drop(&mut self) {
        TEST_FLAVOR_OVERRIDE.with(|cell| *cell.borrow_mut() = self.previous.take());
    }
}

#[cfg(test)]
pub(crate) fn hold_embedded_flavor_for_test(
    flavor: Result<EmbeddedFlavor, FlavorProbeError>,
) -> FlavorOverrideGuard {
    let previous = TEST_FLAVOR_OVERRIDE.with(|cell| cell.borrow_mut().replace(flavor));
    FlavorOverrideGuard { previous }
}

#[cfg(test)]
pub(super) fn test_flavor_override() -> Option<Result<EmbeddedFlavor, FlavorProbeError>> {
    TEST_FLAVOR_OVERRIDE.with(|cell| cell.borrow().clone())
}
