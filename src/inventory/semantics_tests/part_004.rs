
#[test]
fn native_semantic_attached_receipt_rejects_foreign_or_forged_slot() {
    let fixture = ProviderFixture::new();
    let subset = fixture.subset();
    let (retained, sides) = fixture.inputs(&subset);
    let domain = crate::attach::capture::NativeDomainId::mint();
    let receipt = seal_attached_subset_with(
        subset,
        domain,
        CapturePolicy::Allowlisted,
        Ok(crate::kinds::DESCRIPTORS.to_vec()),
        &retained,
        &sides,
        |id| fixture.watched(id),
    )
    .unwrap();
    assert!(
        receipt
            .validate_with(
                domain,
                CapturePolicy::Allowlisted,
                Ok(crate::kinds::DESCRIPTORS.to_vec()),
                &retained,
                &sides,
                |id| fixture.watched(id),
                &BTreeSet::new(),
            )
            .is_ok()
    );
    let foreign = crate::attach::capture::NativeDomainId::mint();
    let mut refused = vec![(
        "foreign Session",
        receipt
            .validate_with(
                foreign,
                CapturePolicy::Allowlisted,
                Ok(crate::kinds::DESCRIPTORS.to_vec()),
                &retained,
                &sides,
                |id| fixture.watched(id),
                &BTreeSet::new(),
            )
            .is_err(),
    )];
    for mutation in 0..3 {
        let mut forged = retained.clone();
        let target = forged.values_mut().next().unwrap();
        match mutation {
            0 => target.slot.file_offset += 1,
            1 => target.slot.descriptor_index = 0,
            _ => target.slot.object = PinnedObjectId(u32::MAX),
        }
        refused.push((
            "forged retained target",
            receipt
                .validate_with(
                    domain,
                    CapturePolicy::Allowlisted,
                    Ok(crate::kinds::DESCRIPTORS.to_vec()),
                    &forged,
                    &sides,
                    |id| fixture.watched(id),
                    &BTreeSet::new(),
                )
                .is_err(),
        ));
    }
    for fault in 0..3 {
        let bad_readback = || {
            if fault == 0 {
                return Err(anyhow!("injected descriptor readback failure"));
            }
            let mut values = crate::kinds::DESCRIPTORS.to_vec();
            if fault == 1 {
                values.pop();
            } else {
                values[retained.values().next().unwrap().slot.descriptor_index as usize] =
                    SlotSemantics::COUNT_ONLY;
            }
            Ok(values)
        };
        refused.push((
            "failed/short/changed initial readback",
            seal_attached_subset_with(
                fixture.subset(),
                domain,
                CapturePolicy::Allowlisted,
                bad_readback(),
                &retained,
                &sides,
                |id| fixture.watched(id),
            )
            .is_err(),
        ));
        refused.push((
            "failed/short/changed final readback",
            receipt
                .validate_with(
                    domain,
                    CapturePolicy::Allowlisted,
                    bad_readback(),
                    &retained,
                    &sides,
                    |id| fixture.watched(id),
                    &BTreeSet::new(),
                )
                .is_err(),
        ));
    }
    for policy in [
        CapturePolicy::AggregateOnly,
        CapturePolicy::UnsafeUnvalidatedMetadata,
    ] {
        refused.push((
            "initial nonallowlisted policy",
            seal_attached_subset_with(
                fixture.subset(),
                domain,
                policy,
                Ok(crate::kinds::DESCRIPTORS.to_vec()),
                &retained,
                &sides,
                |id| fixture.watched(id),
            )
            .is_err(),
        ));
        refused.push((
            "final nonallowlisted policy",
            receipt
                .validate_with(
                    domain,
                    policy,
                    Ok(crate::kinds::DESCRIPTORS.to_vec()),
                    &retained,
                    &sides,
                    |id| fixture.watched(id),
                    &BTreeSet::new(),
                )
                .is_err(),
        ));
    }
    assert!(
        refused.iter().all(|(_, refused)| *refused),
        "refusal controls: {refused:?}"
    );
}

/// In-place downgrade (A′) on an attested session: a retained slot
/// narrowed to descriptor 0 with COUNT_ONLY semantics keeps
/// validating while its switch reads set, so later admissions keep
/// working after a downgrade. An unswitched narrowing still refuses,
/// as do a switched slot with semantic semantics or a moved key.
#[test]
fn native_semantic_attached_receipt_admits_a_switched_count_only_slot() {
    let fixture = ProviderFixture::new();
    let subset = fixture.subset();
    let (retained, sides) = fixture.inputs(&subset);
    let domain = crate::attach::capture::NativeDomainId::mint();
    let receipt = seal_attached_subset_with(
        subset,
        domain,
        CapturePolicy::Allowlisted,
        Ok(crate::kinds::DESCRIPTORS.to_vec()),
        &retained,
        &sides,
        |id| fixture.watched(id),
    )
    .unwrap();
    let index = *retained.keys().next().unwrap();
    let descriptors = || Ok(crate::kinds::DESCRIPTORS.to_vec());
    let mut narrowed = retained.clone();
    let target = narrowed.get_mut(&index).unwrap();
    assert_ne!(target.slot.descriptor_index, 0);
    target.slot.descriptor_index = 0;
    target.slot.semantics = SlotSemantics::COUNT_ONLY;
    let switched = BTreeSet::from([index]);
    assert!(
        receipt
            .validate_with(
                domain,
                CapturePolicy::Allowlisted,
                descriptors(),
                &narrowed,
                &sides,
                |id| fixture.watched(id),
                &switched,
            )
            .is_ok(),
        "a switched count-only narrowing keeps validating"
    );
    assert!(
        receipt
            .validate_with(
                domain,
                CapturePolicy::Allowlisted,
                descriptors(),
                &narrowed,
                &sides,
                |id| fixture.watched(id),
                &BTreeSet::new(),
            )
            .is_err(),
        "an unswitched narrowing still refuses"
    );
    let mut semantic = narrowed.clone();
    semantic.get_mut(&index).unwrap().slot.semantics = retained.get(&index).unwrap().slot.semantics;
    assert!(
        receipt
            .validate_with(
                domain,
                CapturePolicy::Allowlisted,
                descriptors(),
                &semantic,
                &sides,
                |id| fixture.watched(id),
                &switched,
            )
            .is_err(),
        "a switched slot with semantic semantics still refuses"
    );
    let mut moved = narrowed.clone();
    moved.get_mut(&index).unwrap().slot.file_offset += 1;
    assert!(
        receipt
            .validate_with(
                domain,
                CapturePolicy::Allowlisted,
                descriptors(),
                &moved,
                &sides,
                |id| fixture.watched(id),
                &switched,
            )
            .is_err(),
        "a switched slot on a moved key still refuses"
    );
}

/// In-place downgrade (A′): the switched arm compares only the ruled
/// fields (attach key, object, object path, ABI pin, descriptor 0,
/// COUNT_ONLY), so a retained slot stored from a real ambiguity
/// merge's `delta.replace` output keeps validating even though the
/// merger rewrote its names, module list, aliasing and ambiguity
/// flags. A full-slot comparison would refuse every attested lane
/// after a real planner downgrade.
#[test]
fn native_semantic_attached_receipt_admits_a_real_merge_replace_output() {
    use crate::plan::{AttachKey, ModuleId};
    let fixture = ProviderFixture::new();
    let subset = fixture.subset();
    let plan = subset.plan().clone();
    assert!(
        plan.slots.len() >= 2
            && plan
                .slots
                .iter()
                .all(|slot| slot.descriptor_index != 0 && slot.module_ids.len() == 1),
        "the sealed plan starts semantic and single-owned"
    );
    assert_eq!(plan.modules.len(), 1, "one owning module");
    // A rival module claims slot 0's exact target: the rebuilt plan
    // looks exactly like a real re-scan — every semantic slot still
    // single-owned — but slot 0 now belongs to a module object the
    // sealed plan never saw, so the real merger (not a hand-built
    // slot) produces the downgrade output. The rival names the same
    // target differently, so the merger also merges names and latches
    // aliasing.
    let mut rebuilt = plan.clone();
    let rival_id = ModuleId(plan.modules.iter().map(|module| module.id.0).max().unwrap() + 1);
    let mut rival = plan.modules[0].clone();
    rival.id = rival_id;
    rival.object = PinnedObjectId(
        plan.modules
            .iter()
            .map(|module| module.object.0)
            .max()
            .unwrap()
            + 1,
    );
    rebuilt.modules.push(rival);
    rebuilt.slots[0].module_ids = vec![rival_id];
    rebuilt.slots[0].names.push("C_Sign".to_string());
    let mut merged = plan.clone();
    let delta = merged.extend_exact(rebuilt).expect("a rival claim merges");
    assert_eq!(
        delta.replace.len(),
        1,
        "only the rival-claimed slot replaces: {}",
        delta
            .replace
            .iter()
            .map(|slot| slot.index.to_string())
            .collect::<Vec<_>>()
            .join(",")
    );
    let replace = delta.replace[0].clone();
    assert_eq!(replace.index, 0);
    assert_eq!(replace.descriptor_index, 0);
    assert_eq!(replace.semantics, SlotSemantics::COUNT_ONLY);
    assert_eq!(AttachKey::of(&replace), AttachKey::of(&plan.slots[0]));
    // The merger evolved exactly the non-ruled fields a full-slot
    // comparison would trip on.
    assert!(
        replace.semantic_ambiguous,
        "the merge marks the replaced slot ambiguous"
    );
    assert_ne!(
        replace.module_ids, plan.slots[0].module_ids,
        "the merge rewrites the owner list"
    );
    assert_ne!(
        replace.names, plan.slots[0].names,
        "the merge merges rival names"
    );
    assert!(
        replace.aliased && !plan.slots[0].aliased,
        "the merge latches aliasing"
    );
    let (retained, sides) = fixture.inputs(&subset);
    let domain = crate::attach::capture::NativeDomainId::mint();
    let receipt = seal_attached_subset_with(
        subset,
        domain,
        CapturePolicy::Allowlisted,
        Ok(crate::kinds::DESCRIPTORS.to_vec()),
        &retained,
        &sides,
        |id| fixture.watched(id),
    )
    .unwrap();
    let mut narrowed = retained.clone();
    narrowed.get_mut(&0).unwrap().slot = replace;
    assert!(
        receipt
            .validate_with(
                domain,
                CapturePolicy::Allowlisted,
                Ok(crate::kinds::DESCRIPTORS.to_vec()),
                &narrowed,
                &sides,
                |id| fixture.watched(id),
                &BTreeSet::from([0]),
            )
            .is_ok(),
        "a switched merge-replace output keeps validating on its ruled fields"
    );
}

/// In-place downgrade (A′): a slot whose switch reads set while its
/// retained descriptor is still semantic refuses — userspace and the
/// narrowed BPF slot disagree (failed read-back without rollback, an
/// inverted guard, or an outside writer), so the attested receipt
/// must not admit it.
#[test]
fn native_semantic_attached_receipt_refuses_a_switched_semantic_slot() {
    let fixture = ProviderFixture::new();
    let subset = fixture.subset();
    let (retained, sides) = fixture.inputs(&subset);
    let domain = crate::attach::capture::NativeDomainId::mint();
    let receipt = seal_attached_subset_with(
        subset,
        domain,
        CapturePolicy::Allowlisted,
        Ok(crate::kinds::DESCRIPTORS.to_vec()),
        &retained,
        &sides,
        |id| fixture.watched(id),
    )
    .unwrap();
    let index = *retained.keys().next().unwrap();
    assert_ne!(
        retained.get(&index).unwrap().slot.descriptor_index,
        0,
        "the retained slot stays semantic"
    );
    assert!(
        receipt
            .validate_with(
                domain,
                CapturePolicy::Allowlisted,
                Ok(crate::kinds::DESCRIPTORS.to_vec()),
                &retained,
                &sides,
                |id| fixture.watched(id),
                &BTreeSet::from([index]),
            )
            .is_err(),
        "a switched slot with a semantic descriptor refuses"
    );
    assert!(
        receipt
            .validate_with(
                domain,
                CapturePolicy::Allowlisted,
                Ok(crate::kinds::DESCRIPTORS.to_vec()),
                &retained,
                &sides,
                |id| fixture.watched(id),
                &BTreeSet::new(),
            )
            .is_ok(),
        "the same unswitched slot still validates"
    );
}

struct SealedFixture {
    receipt: AttachedSemanticSet,
    domain: crate::attach::capture::NativeDomainId,
    retained: BTreeMap<u32, RetainedStaticTarget>,
    sides: BTreeSet<StaticEndpoint>,
}

fn seal_fixture(fixture: &ProviderFixture) -> SealedFixture {
    let domain = crate::attach::capture::NativeDomainId::mint();
    let subset = fixture.subset();
    let (retained, sides) = fixture.inputs(&subset);
    let receipt = seal_attached_subset_with(
        subset,
        domain,
        CapturePolicy::Allowlisted,
        Ok(crate::kinds::DESCRIPTORS.to_vec()),
        &retained,
        &sides,
        |object| fixture.watched(object),
    )
    .unwrap();
    SealedFixture {
        receipt,
        domain,
        retained,
        sides,
    }
}

#[test]
fn native_semantic_partial_affecting_set_refuses() {
    let fixture = ProviderFixture::new();
    let complete = fixture.subset();
    let (retained, sides) = fixture.inputs(&complete);
    let domain = crate::attach::capture::NativeDomainId::mint();
    assert!(
        seal_attached_subset_with(
            complete,
            domain,
            CapturePolicy::Allowlisted,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            &retained,
            &sides,
            |id| fixture.watched(id)
        )
        .is_ok()
    );
    let (mut engine, path, count_only) = fixture.over_capacity_inputs();
    let before = engine.plan().clone();
    assert!(
        before.slots.len() > p11scope_ebpf_common::MAX_SLOTS as usize,
        "complete provider claims exceed the actual Detailed capacity"
    );
    assert!(
        before
            .slots
            .iter()
            .any(|slot| slot.file_offset == count_only && slot.descriptor_index == 0),
        "the pre-admission population contains the required count-only affecting endpoint"
    );
    let too_large_manifest = prepare_attested_subset(&mut engine, &[path]);
    assert!(
        too_large_manifest.subset.is_none(),
        "existing planner already refuses an operator manifest that itself exceeds capacity whole"
    );
    let prepared = prepare_attested_subset(&mut engine, &[fixture.write_manifest()]);
    if let Some(subset) = &prepared.subset {
        assert!(
            !subset.plan().slots.is_empty(),
            "actual planner admitted a nonempty operator prefix"
        );
        assert!(subset.plan().slots.len() < before.slots.len());
        assert!(
            !subset
                .plan()
                .slots
                .iter()
                .any(|slot| slot.file_offset == count_only),
            "actual prefix omitted the independently required count-only endpoint"
        );
    }
    assert!(
        prepared.subset.is_none(),
        "required claims must be preserved before admission; plan.slots cannot certify its own truncated prefix"
    );
    assert_eq!(
        engine.plan(),
        &before,
        "Detailed refusal cannot change broad physical claims"
    );
    for missing in 0..2 {
        let subset = fixture.subset();
        let (mut partial, mut sides) = fixture.inputs(&subset);
        if missing == 0 {
            partial.pop_last();
        } else {
            sides.pop_last();
        }
        assert!(
            seal_attached_subset_with(
                subset,
                domain,
                CapturePolicy::Allowlisted,
                Ok(crate::kinds::DESCRIPTORS.to_vec()),
                &partial,
                &sides,
                |id| fixture.watched(id)
            )
            .is_err(),
            "one retained endpoint/side missing must refuse the whole affecting set"
        );
    }
    for missing in 0..3 {
        let mut unresolved = ProviderFixture::new();
        let mut source = unresolved.source(["C_SignInit", "C_Sign"]);
        if missing < 2 {
            for function in &mut unresolved.manifest.surfaces[0].functions {
                if function.name == "C_SignUpdate" {
                    function.resolution = if missing == 0 {
                        Resolution::Unmapped
                    } else {
                        Resolution::UnusableFile {
                            reason: "null pointer".into(),
                            path_hex: String::new(),
                        }
                    };
                }
            }
        } else {
            source.scanned.tables[0]
                .unpinned
                .push(crate::plan::Skipped {
                    subject: "C_SignUpdate".into(),
                    reason: "no retained file identity for non-null affecting target".into(),
                });
        }
        assert!(crate::manifest_input::validate_structure(&unresolved.manifest).is_empty());
        let mut engine = engine_for_test(Vec::new(), vec![source], unresolved.pins.clone());
        let before = engine.plan().clone();
        assert_eq!(before.slots.len(), 2, "known endpoints remain nonempty");
        let prepared = prepare_attested_subset(&mut engine, &[unresolved.write_manifest()]);
        assert!(
            prepared.subset.is_none(),
            "a non-null affecting manifest/scan entry without a retained target cannot silently disappear"
        );
        assert_eq!(prepared.refusals, vec![SemanticRefusal::IncompleteProvider]);
        assert_eq!(engine.plan(), &before);
    }
}
