
/// Stale subset pins refuse the seal at their site.
#[test]
fn unproven_site_seal_pins_changed_names_the_site() {
    let fixture = ProviderFixture::new();
    let subset = fixture.subset();
    let (retained, sides) = fixture.inputs(&subset);
    let domain = crate::attach::capture::NativeDomainId::mint();
    // Non-vacuity: the same subset seals with fresh pins.
    let sealed = seal_attached_subset_with(
        fixture.subset(),
        domain,
        CapturePolicy::Allowlisted,
        Ok(crate::kinds::DESCRIPTORS.to_vec()),
        &retained,
        &sides,
        |id| fixture.watched(id),
    );
    assert!(sealed.is_ok(), "the twin seals: {sealed:?}");
    // A real on-disk change after pinning: the gate re-judges current
    // pins on every call, so only changed bytes (never a latch) refuse.
    {
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&fixture.manifest.module_path)
            .unwrap();
        file.write_all(b"x").unwrap();
        file.sync_all().unwrap();
    }
    let refused = seal_attached_subset_with(
        subset,
        domain,
        CapturePolicy::Allowlisted,
        Ok(crate::kinds::DESCRIPTORS.to_vec()),
        &retained,
        &sides,
        |id| fixture.watched(id),
    );
    assert!(
        matches!(
            refused,
            Err(SemanticRefusal::ProviderInstanceUnproven(
                UnprovenSite::SealPinsChanged
            ))
        ),
        "stale subset pins name their site: {refused:?}"
    );
}

/// A required object without a watched file refuses at its site.
#[test]
fn unproven_site_seal_watched_missing_names_the_site() {
    let fixture = ProviderFixture::new();
    let sealed = seal_fixture(&fixture);
    assert_eq!(
        sealed.receipt.validate_with(
            sealed.domain,
            CapturePolicy::Allowlisted,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            &sealed.retained,
            &sealed.sides,
            |_| None,
            &BTreeSet::new(),
        ),
        Err(SemanticRefusal::ProviderInstanceUnproven(
            UnprovenSite::SealWatchedMissing
        )),
        "a missing watched file names its site"
    );
}

/// A watched target from another file refuses at its site.
#[test]
fn unproven_site_seal_target_mismatch_names_the_site() {
    let fixture = ProviderFixture::new();
    let sealed = seal_fixture(&fixture);
    // A second fixture pins a different file (different pin); its
    // watched target cannot prove this subset's provider.
    let other = ProviderFixture::new();
    let other_object = other.pins.pinned().next().unwrap().id;
    assert_eq!(
        sealed.receipt.validate_with(
            sealed.domain,
            CapturePolicy::Allowlisted,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            &sealed.retained,
            &sealed.sides,
            |_| other.watched(other_object),
            &BTreeSet::new(),
        ),
        Err(SemanticRefusal::ProviderInstanceUnproven(
            UnprovenSite::SealTargetMismatch
        )),
        "a foreign watched target names its site"
    );
}

/// One library's file changes while the session runs: an admission of the
/// other library goes on, one of the changed library is refused, and a new
/// attachment over both is refused.
#[test]
fn a_changed_file_refuses_only_its_own_provider_in_a_running_session() {
    let healthy = ProviderFixture::new();
    let changing = ProviderFixture::new();
    let mut engine = engine_for_test(Vec::new(), Vec::new(), PinnedObjects::empty());
    let paths = [healthy.write_manifest(), changing.write_manifest()];
    let subset = prepare_attested_subset(&mut engine, &paths)
        .subset
        .expect("both libraries mint");
    let (retained, sides) = healthy.inputs(&subset);
    let watched: BTreeMap<_, _> = subset
        .required()
        .keys()
        .map(|id| (*id, subset.pins().retain_inventory_target(*id).unwrap()))
        .collect();
    let watched = |id: PinnedObjectId| watched.get(&id).map(|target| target.share());
    let id_of = |fixture: &ProviderFixture| {
        subset
            .pins()
            .id_for_path(&fixture.manifest.module_path)
            .unwrap()
    };
    let (healthy_id, changing_id) = (id_of(&healthy), id_of(&changing));
    let domain = crate::attach::capture::NativeDomainId::mint();
    let receipt = seal_attached_subset_with(
        subset,
        domain,
        CapturePolicy::Allowlisted,
        Ok(crate::kinds::DESCRIPTORS.to_vec()),
        &retained,
        &sides,
        watched,
    )
    .unwrap();
    let judge = |judged| {
        receipt.validate_files_with(
            domain,
            CapturePolicy::Allowlisted,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            &retained,
            &sides,
            watched,
            &BTreeSet::new(),
            judged,
        )
    };
    assert_eq!(judge(JudgedFiles::Of(changing_id)), Ok(()));
    std::fs::write(&changing.manifest.module_path, b"other bytes").unwrap();
    assert_eq!(judge(JudgedFiles::Of(healthy_id)), Ok(()));
    let refused = Err(SemanticRefusal::ProviderInstanceUnproven(
        UnprovenSite::SealPinsChanged,
    ));
    assert_eq!(judge(JudgedFiles::Of(changing_id)), refused);
    assert_eq!(judge(JudgedFiles::All), refused);
}
