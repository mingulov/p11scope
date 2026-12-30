
#[test]
#[ignore = "privileged: loads BPF, attaches fentry hooks and uprobes"]
fn privileged_system_identity_anchor_preserves_watched_instance() -> Result<()> {
    use crate::discovery::identity::ExaminedObject;
    use crate::discovery::kernel_identity::{AnchorPass, ExaminedCustody, KernelAnchorExclusions};
    use crate::discovery::sweep_attribution::{SegmentPolicy};
    use scopekit_hostenv::lease::{ReservationOwner};

    let CmdSetup {
        _directory,
        provider,
        mut target,
    } = spawn_cmd_target()?;
    let (_view, pins, plan, key) = pin_and_plan(target.pid(), &provider, &["C_GetSlotInfo"])?;
    let object = plan.slots[0].object;
    let mut harness = Harness::start(&plan, target.pid(), &pins)?;
    target.command(b'c')?;
    let first = single_join(&pump_until(&mut harness, &target, 1)?)?;

    // A real external shared-mm mutation advances only the per-file
    // global epoch: the target's mapping and own epoch are unchanged, so
    // the instance continues. Establish this before the preservation
    // assertion, including on RED.
    let mutation_before = harness.session.instance_maps().counters()?;
    ensure!(target.command(b'v')? == "SHARER");
    let mutation_after = harness.session.instance_maps().counters()?;
    target.command(b'c')?;
    let after_mutation = single_join(&pump_until(&mut harness, &target, 1)?)?;
    ensure!(
        mutation_after.global_bumps > mutation_before.global_bumps
            && mutation_after.shared > mutation_before.shared
            && mutation_after.local_bumps == mutation_before.local_bumps
            && after_mutation == first,
        "a foreign shared-mm mutation did not continue the watched instance: \
         {mutation_before:?} -> {mutation_after:?}"
    );

    // Renewing control: the target's own mapping changes still mint.
    // Later checks compare against the last own instance.
    target.command(b'p')?;
    target.command(b'c')?;
    let own = single_join(&pump_until(&mut harness, &target, 1)?)?;
    ensure!(own != first, "the target's own mapping kept the instance");
    target.command(b'P')?;
    target.command(b'c')?;
    let own2 = single_join(&pump_until(&mut harness, &target, 1)?)?;
    ensure!(own2 != own, "the target's own unmap kept the instance");

    // Unexcluded anchors reach the actual native witness, which knows the
    // observer's own mappings and moves no other process's epoch for them.
    let anchor_counters = harness.session.instance_maps().counters()?;
    let unexcluded_before = harness.session.instance_maps().complete_epochs(
        target.pin.pidfd().map_err(anyhow::Error::msg)?,
        harness.file_slot,
    )?;
    let unexcluded_pins = pins.clone();
    crate::inventory_capture::collect_off_thread(
        move || {
            let custody = ExaminedCustody::new(
                ReservationOwner::for_examined(SegmentPolicy::from_headroom(128, 0, 0), 0),
                BTreeMap::new(),
            );
            drop(AnchorPass::prepare(
                &unexcluded_pins,
                [(key, object)],
                custody,
            ));
        },
        Duration::from_millis(20),
        &mut || {},
    );
    let unexcluded_after = harness.session.instance_maps().complete_epochs(
        target.pin.pidfd().map_err(anyhow::Error::msg)?,
        harness.file_slot,
    )?;
    target.command(b'c')?;
    let original = single_join(&pump_until(&mut harness, &target, 1)?)?;
    ensure!(
        unexcluded_after == unexcluded_before
            && harness.session.instance_maps().counters()?.watched_hits
                > anchor_counters.watched_hits
            && original == own2,
        "unexcluded System identity anchors moved the watched instance's epochs"
    );

    let retained = harness
        .session
        .instance_tracking()
        .watched(object)
        .context("the original provider is still watched")?
        .retained_target();
    let unrelated_path = _directory.path().join("unrelated-anchor");
    std::fs::write(&unrelated_path, [0u8; 4096])?;
    let unrelated_path = unrelated_path.canonicalize()?;
    let main_thread = std::thread::current().id();
    let mut preserved = true;
    let mut validated = 0usize;
    for pass in 0..2 {
        let before_maps = std::fs::read(format!("/proc/{}/maps", target.pid()))?;
        let before = harness.session.instance_maps().complete_epochs(
            target.pin.pidfd().map_err(anyhow::Error::msg)?,
            harness.file_slot,
        )?;
        let counters_before = harness.session.instance_maps().counters()?;
        // Use the production exclusion snapshot of the actual watched
        // target. An unrelated examined anchor must still be mapped and
        // released, so the mixed pass cannot pass by disabling all anchors.
        let worker_pins = pins.clone();
        let worker_exclusions = KernelAnchorExclusions::from_targets([&retained]);
        let worker_unrelated = unrelated_path.clone();
        let (worker, took) = crate::inventory_capture::collect_off_thread(
            move || -> Result<_> {
                let file = std::fs::File::open(&worker_unrelated)?;
                let mapping = mapping_file_key(&file).map_err(anyhow::Error::msg)?;
                let mapped = crate::discovery::identity::self_mapped_file(&file)
                    .map_err(anyhow::Error::msg)?;
                let examined = ExaminedObject {
                    key: ObjectKey {
                        device: Device {
                            major: mapping.device_major,
                            minor: mapping.device_minor,
                        },
                        inode: mapping.inode,
                    },
                    identity: mapped.identity,
                    key_is_identity: false,
                };
                let mut custody = ExaminedCustody::new(
                    ReservationOwner::for_examined(SegmentPolicy::from_headroom(128, 0, 0), 1),
                    BTreeMap::new(),
                );
                let scan = custody.begin_scan();
                if !custody.offer(scan, examined, file, || true) {
                    // Gate-census refusal twin: this single offer is the
                    // only census, so a refusal fails custody with
                    // nothing taken; the caller skips this pass.
                    ensure!(
                        custody.failed(),
                        "unrelated custody refused without failing"
                    );
                    ensure!(
                        (
                            custody.owner.snapshot().examined,
                            custody.owner.snapshot().peak_examined
                        ) == (0, 0),
                        "refused custody holds examined leases"
                    );
                    return Ok((std::thread::current().id(), false));
                }
                let anchors = AnchorPass::prepare_excluding(
                    &worker_pins,
                    [(key, object)],
                    custody,
                    &worker_exclusions,
                );
                let has_unrelated_mapping = || -> Result<bool> {
                    Ok(std::fs::read_to_string("/proc/self/maps")?
                        .lines()
                        .any(|line| line.ends_with(worker_unrelated.to_str().unwrap())))
                };
                ensure!(
                    has_unrelated_mapping()?,
                    "unrelated identity anchor was not mapped"
                );
                drop(anchors);
                ensure!(
                    !has_unrelated_mapping()?,
                    "unrelated identity anchor was not released"
                );
                Ok((std::thread::current().id(), true))
            },
            Duration::from_millis(20),
            &mut || {},
        )?;
        ensure!(
            worker != main_thread,
            "identity anchors did not use the worker"
        );
        if !took {
            continue;
        }
        validated += 1;
        let after = harness.session.instance_maps().complete_epochs(
            target.pin.pidfd().map_err(anyhow::Error::msg)?,
            harness.file_slot,
        )?;
        let counters_after = harness.session.instance_maps().counters()?;
        ensure!(
            before_maps == std::fs::read(format!("/proc/{}/maps", target.pid()))?
                && target.pin.still_the_same(),
            "the idle target changed during identity anchor preparation"
        );
        let observation = harness.scan(&target, false)?;
        target.command(b'c')?;
        let joined = single_join(&pump_until(&mut harness, &target, 1)?)?;
        let continued = observation == Some(ObserveOutcome::Continued) && joined == original;
        eprintln!(
            "H6_SYSTEM_IDENTITY_ANCHOR pass={pass} epochs_equal={} continued={continued} \
             local_delta={} global_delta={} fault_delta={} \
             counters_before={counters_before:?} counters_after={counters_after:?}",
            before == after,
            after.local.saturating_sub(before.local),
            after.global.saturating_sub(before.global),
            after.fault.saturating_sub(before.fault),
        );
        preserved &= before == after && continued;
    }
    ensure!(
        validated >= 1,
        "no pass validated anchors (every pass twinned a gate-census refusal)"
    );
    ensure!(
        preserved,
        "System identity anchors changed the idle target's watched instance; \
         inspect actual H6_SYSTEM_IDENTITY_ANCHOR epoch/counter deltas"
    );
    Ok(())
}

#[test]
#[ignore = "privileged: loads BPF, attaches fentry hooks and uprobes"]
fn privileged_inventory_worker_scan_preserves_watched_instance() -> Result<()> {
    use crate::discovery::hooks::HookRegistry;
    use crate::discovery::identity::RetainedMappedIdentities;

    let CmdSetup {
        _directory,
        provider,
        mut target,
    } = spawn_cmd_target()?;
    let (_view, pins, plan, _key) = pin_and_plan(target.pid(), &provider, &["C_GetSlotInfo"])?;
    let retained = pins
        .retain_inventory_target(pins.pinned().next().context("owned pin")?.id)
        .map_err(anyhow::Error::msg)?;
    let mut harness = Harness::start(&plan, target.pid(), &pins)?;
    target.command(b'c')?;
    let first = single_join(&pump_until(&mut harness, &target, 1)?)?;

    // Establish the genuine global-mutation control before the regression
    // assertion, so RED still proves that the real hooks and router respond.
    // The existing fixture's short-lived CLONE_VM child is reaped by 'v'.
    // A foreign mutation moves only the global epoch, so it continues.
    let external_before = harness.session.instance_maps().counters()?;
    ensure!(target.command(b'v')? == "SHARER");
    let external_after = harness.session.instance_maps().counters()?;
    target.command(b'c')?;
    let after_external = single_join(&pump_until(&mut harness, &target, 1)?)?;
    ensure!(
        external_after.global_bumps > external_before.global_bumps
            && external_after.shared > external_before.shared
            && external_after.local_bumps == external_before.local_bumps
            && after_external == first,
        "a real external shared-mm mutation did not continue the instance: \
         {external_before:?} -> {external_after:?}"
    );

    // Renewing control: the target's own mapping changes still mint.
    // Later checks compare against the last own instance.
    target.command(b'p')?;
    target.command(b'c')?;
    let own = single_join(&pump_until(&mut harness, &target, 1)?)?;
    ensure!(
        own != after_external,
        "the target's own mapping kept the instance"
    );
    target.command(b'P')?;
    target.command(b'c')?;
    let original = single_join(&pump_until(&mut harness, &target, 1)?)?;
    ensure!(original != own, "the target's own unmap kept the instance");
    let pid = target.pid();
    let pin = target.pin.clone();
    let cookie = harness
        .session
        .instance_maps()
        .cookie(pin.pidfd().map_err(anyhow::Error::msg)?)?
        .context("the real target call established its image cookie")?;
    let current_image = |harness: &mut Harness| -> Result<_> {
        harness
            .session
            .query_images(
                &[&pin],
                capture::ReadWindow::new(1, Instant::now() + Duration::from_secs(3))?,
            )
            .map_err(|reason| anyhow!("native current image query refused: {reason:?}"))?
            .image(cookie)
            .context("the original process still has its current image")
    };
    let image = current_image(&mut harness)?;
    let policy = crate::plan::AdmissionPolicy::inventory(
        crate::capacity::inventory_endpoint_budget(None).map_err(anyhow::Error::msg)?,
    );
    let main_thread = std::thread::current().id();
    let mut preserved = true;
    for pass in 0..2 {
        let before_maps = std::fs::read(format!("/proc/{}/maps", target.pid()))?;
        let before = harness.session.instance_maps().complete_epochs(
            target.pin.pidfd().map_err(anyhow::Error::msg)?,
            harness.file_slot,
        )?;
        let counters_before = harness.session.instance_maps().counters()?;
        // The same snapshot constructor used by the coordinator's collector:
        // the original target/file proof, calibrated before it was watched.
        let budget = CaptureWorkBudget::default()
            .with_retained_mapped_identities(RetainedMappedIdentities::from_targets([&retained]));
        // The same production scan/pinning path used by Inventory's collector,
        // on its real worker. No target command runs during this collection.
        // Owned inputs: the worker is an owned thread, so the provider path
        // crosses by clone (`pid`/`policy` copy, `budget` is per-iteration).
        let worker_provider = provider.clone();
        let (worker, catalog) = crate::inventory_capture::collect_off_thread(
            move || {
                (
                    std::thread::current().id(),
                    crate::inspect_system::collect_pid_with_budget(
                        pid,
                        std::slice::from_ref(&worker_provider),
                        &HookRegistry::default(),
                        policy,
                        budget,
                    ),
                )
            },
            Duration::from_millis(20),
            &mut || {},
        );
        ensure!(
            worker != main_thread,
            "the production scan must run on its worker"
        );
        ensure!(
            catalog?.scanned == 1,
            "the owned target was not deep-scanned"
        );
        let after = harness.session.instance_maps().complete_epochs(
            target.pin.pidfd().map_err(anyhow::Error::msg)?,
            harness.file_slot,
        )?;
        let counters_after = harness.session.instance_maps().counters()?;
        ensure!(
            before_maps == std::fs::read(format!("/proc/{}/maps", target.pid()))?
                && current_image(&mut harness)? == image,
            "the idle target changed its mapping or image during the observer scan"
        );
        let observation = harness.scan(&target, false)?;
        target.command(b'c')?;
        let joined = single_join(&pump_until(&mut harness, &target, 1)?)?;
        let continued = observation == Some(ObserveOutcome::Continued) && joined == original;
        // Aggregate deltas come from the actual native maps. No epoch values
        // or image identities are fabricated or emitted as public evidence.
        eprintln!(
            "H6_OBSERVER_SCAN pass={pass} epochs_equal={} continued={continued} \
             local_delta={} global_delta={} fault_delta={} \
             counters_before={counters_before:?} counters_after={counters_after:?}",
            before == after,
            after.local.saturating_sub(before.local),
            after.global.saturating_sub(before.global),
            after.fault.saturating_sub(before.fault),
        );
        preserved &= before == after && continued;
    }
    ensure!(
        preserved,
        "Inventory's observer scan changed an idle target's watched instance; \
         inspect the actual H6_OBSERVER_SCAN epoch/counter deltas"
    );
    Ok(())
}

#[test]
#[ignore = "privileged: loads BPF, attaches fentry hooks and uprobes"]
fn privileged_instance_routing_separates_reload_sibling_and_mutation() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let provider = compile(directory.path(), true)?;
    let driver = compile(directory.path(), false)?;
    let churn_file = directory.path().join("unrelated.bin");
    std::fs::write(&churn_file, [0u8; 4096])?;
    let churn_so = directory.path().join("unrelated.so");
    std::fs::copy(&provider, &churn_so)?;
    let mut target = Target::spawn(
        &driver,
        &["cmd".as_ref(), provider.as_os_str()],
        &[("CHURN_FILE", &churn_file), ("CHURN_SO", &churn_so)],
    )?;
    let ready = target.line(Duration::from_secs(10))?;
    ensure!(ready.starts_with("READY"), "{ready}");
    let (_view, pins, plan, _key) = pin_and_plan(target.pid(), &provider, &["C_GetSlotInfo"])?;
    let _stats = enable_bpf_stats()?;
    let mut harness = Harness::start(&plan, target.pid(), &pins)?;
    // Matrix evidence: every loaded program's verifier work while this
    // session holds it (`verified_insns` exists from 5.16).
    if let Some(out) = std::env::var_os("P11SCOPE_T3A_PROG_SHOW") {
        let shown = Command::new("bpftool")
            .args(["prog", "show", "--json"])
            .output()?;
        ensure!(shown.status.success(), "bpftool prog show failed");
        std::fs::write(out, &shown.stdout)?;
    }
    let counters_before = harness.session.instance_maps().counters()?;
    ensure!(
        counters_before.calib_hits >= 1,
        "calibration hit: {counters_before:?}"
    );

    let mut steps = Vec::new();
    // Gen 0, three calls: one instance.
    for _ in 0..3 {
        target.command(b'c')?;
    }
    let a = single_join(&pump_until(&mut harness, &target, 3)?)?;
    steps.push(("gen0", a));
    // Unrelated file mapping churn: no bump, same instance.
    let local_before = harness.session.instance_maps().counters()?.local_bumps;
    target.command(b'm')?;
    target.command(b'c')?;
    let after_unrelated = single_join(&pump_until(&mut harness, &target, 1)?)?;
    ensure!(after_unrelated == a, "unrelated churn changed the instance");
    ensure!(
        harness.session.instance_maps().counters()?.local_bumps == local_before,
        "unrelated mapping bumped a watched epoch"
    );
    // Memory changes that are not the provider's never renew its instance:
    // each of the seven once, and no watched epoch moves.
    let epochs = |harness: &Harness, target: &Target| -> Result<_> {
        harness.session.instance_maps().complete_epochs(
            target.pin.pidfd().map_err(anyhow::Error::msg)?,
            harness.file_slot,
        )
    };
    let before = epochs(&harness, &target)?;
    let churned = target.command(b'N')?;
    ensure!(
        churned == "CHURNED anon=1 mremap=1 fixed=1 mprotect=1 file=1 dl=1 ptext=1 errors=0",
        "{churned}"
    );
    let after = epochs(&harness, &target)?;
    ensure!(
        before == after,
        "an unrelated change moved a watched epoch: {before:?} -> {after:?}"
    );
    target.command(b'c')?;
    let after_churn = single_join(&pump_until(&mut harness, &target, 1)?)?;
    ensure!(after_churn == a, "unrelated changes renewed the instance");
    // Same-address reload: a new instance, never the old one.
    let reload = target.command(b'r')?;
    let fields: Vec<_> = reload.split_whitespace().collect();
    ensure!(
        fields.len() == 4 && fields[2] == fields[3],
        "not same-address: {reload}"
    );
    target.command(b'c')?;
    target.command(b'c')?;
    let b = single_join(&pump_until(&mut harness, &target, 2)?)?;
    ensure!(b != a, "same-address reload revived instance {a:?}");
    steps.push(("gen1", b));
    // An extra provider mapping (direct mmap) is a watched mutation: the
    // conservative outcome is a new incarnation (named gap D2), never a join.
    target.command(b'p')?;
    target.command(b'c')?;
    let c = single_join(&pump_until(&mut harness, &target, 1)?)?;
    ensure!(c != b, "extra provider mapping kept the instance");
    // mremap of a provider mapping reaches the copy_vma fexit hook.
    let copies = copy_hook_runs(&harness)?;
    target.command(b'M')?;
    let copied = copy_hook_runs(&harness)? - copies;
    ensure!(copied >= 1, "mremap did not reach the copy_vma hook");
    target.command(b'c')?;
    let moved = single_join(&pump_until(&mut harness, &target, 1)?)?;
    ensure!(moved != c, "provider mremap kept the instance");
    target.command(b'P')?;
    target.command(b'c')?;
    let d = single_join(&pump_until(&mut harness, &target, 1)?)?;
    ensure!(d != moved, "provider unmap kept the instance");
    // A CLONE_VM non-thread child mutating the provider in the shared mm:
    // marked at fork, its mutations go to the file's global epoch only.
    // The target's mapping and own epoch are unchanged, so it continues.
    let shared_before = harness.session.instance_maps().counters()?;
    target.command(b'v')?;
    let shared_after = harness.session.instance_maps().counters()?;
    ensure!(
        shared_after.shared >= shared_before.shared + 2
            && shared_after.global_bumps >= shared_before.global_bumps + 2
            && shared_after.local_bumps == shared_before.local_bumps,
        "CLONE_VM sharer was not globalized: {shared_before:?} -> {shared_after:?}"
    );
    target.command(b'c')?;
    let after_sharer = single_join(&pump_until(&mut harness, &target, 1)?)?;
    ensure!(
        after_sharer == d,
        "a sharer's mutation did not continue the instance"
    );
    // dlmopen sibling: two loads of one file, two instances.
    target.command(b'd')?;
    target.command(b'c')?;
    target.command(b'C')?;
    let routed = pump_until(&mut harness, &target, 2)?;
    let main: Vec<_> = routed
        .iter()
        .copied()
        .filter(|r| r.tag & 0xff00_0000 == TAG_MAIN)
        .collect();
    let sibling: Vec<_> = routed
        .iter()
        .copied()
        .filter(|r| r.tag & 0xff00_0000 == TAG_SIBLING)
        .collect();
    let e = single_join(&main)?;
    let f = single_join(&sibling)?;
    ensure!(e != f, "dlmopen siblings joined one instance");
    let earlier = [a, b, c, moved, d, after_sharer];
    ensure!(!earlier.contains(&e) && !earlier.contains(&f));
    let counters = harness.session.instance_maps().counters()?;
    let hooks = harness.session.instance_hook_stats()?;
    eprintln!(
        "T3A_ROUTING steps={steps:?} sibling=({e:?},{f:?}) counters={counters:?} hooks={hooks:?} scans={:?} minted={}",
        harness.scan,
        harness.capture.router().instances_minted()
    );
    ensure!(counters.local_bumps > counters_before.local_bumps);
    ensure!(counters.faults == 0 && harness.misses == 0);
    ensure!(harness.session.instance_maps().sticky()? == 0);
    Ok(())
}

/// Live marker twin: a sharer's global-only churn must taint the router
/// end-to-end. Zero before the `v` step (negative control), then one
/// tainted continuation and one tainted join after it. RED live while the
/// router twins stay green means live epochs diverge from the router
/// predicate — a finding, never a marker-widening license.
#[test]
#[ignore = "privileged: loads BPF, attaches fentry hooks and uprobes"]
fn privileged_instance_b17_counters_observe_sharer_churn() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let provider = compile(directory.path(), true)?;
    let driver = compile(directory.path(), false)?;
    let mut target = Target::spawn(&driver, &["cmd".as_ref(), provider.as_os_str()], &[])?;
    let ready = target.line(Duration::from_secs(10))?;
    ensure!(ready.starts_with("READY"), "{ready}");
    let (_view, pins, plan, _key) = pin_and_plan(target.pid(), &provider, &["C_GetSlotInfo"])?;
    let mut harness = Harness::start(&plan, target.pid(), &pins)?;
    // Gen 0, three calls: one instance, no churn yet.
    for _ in 0..3 {
        target.command(b'c')?;
    }
    let a = single_join(&pump_until(&mut harness, &target, 3)?)?;
    // Negative control: nothing global-only crossed the router yet.
    let before = harness.capture.router().counters();
    ensure!(
        before.continued_across_global == 0 && before.joined_across_global == 0,
        "marker counters nonzero before sharer churn: {before:?}"
    );
    // A CLONE_VM non-thread child mutating the provider in the shared mm:
    // marked at fork, its mutations go to the file's global epoch only.
    let shared_before = harness.session.instance_maps().counters()?;
    let sharer = target.command(b'v')?;
    ensure!(sharer == "SHARER", "{sharer}");
    let shared_after = harness.session.instance_maps().counters()?;
    ensure!(
        shared_after.shared >= shared_before.shared + 2
            && shared_after.global_bumps >= shared_before.global_bumps + 2
            && shared_after.local_bumps == shared_before.local_bumps,
        "CLONE_VM sharer was not globalized: {shared_before:?} -> {shared_after:?}"
    );
    // Continuation + one joined call: the same instance, now tainted.
    target.command(b'c')?;
    let after_sharer = single_join(&pump_until(&mut harness, &target, 1)?)?;
    ensure!(
        after_sharer == a,
        "a sharer's mutation did not continue the instance"
    );
    let counters = harness.capture.router().counters();
    ensure!(
        counters.continued_across_global >= 1,
        "live global-only continuation left no marker: {counters:?}"
    );
    ensure!(
        counters.joined_across_global >= 1,
        "join through the tainted entry left no marker: {counters:?}"
    );
    ensure!(
        counters.continued >= counters.continued_across_global,
        "continued total below its global-only subset: {counters:?}"
    );
    let kernel = harness.session.instance_maps().counters()?;
    eprintln!(
        "B17_COUNTERS a={a:?} after={after_sharer:?} counters={counters:?} kernel={kernel:?} scans={:?} minted={} sticky={}",
        harness.scan,
        harness.capture.router().instances_minted(),
        harness.session.instance_maps().sticky()?
    );
    Ok(())
}

/// Live drain twin: the post-sharer continuation must disclose the tainted
/// identity exactly once through the capture report, then stay silent on a
/// same-triple refresh (sticky, no re-yield). The production drain site
/// consumes the router queue every scan, so the positive assertion reads
/// the drained TickReport; the test-only forwarder pins queue-level
/// negative/terminal emptiness.
#[test]
#[ignore = "privileged: loads BPF, attaches fentry hooks and uprobes"]
fn privileged_instance_b17_drain_yields_identity_once_live() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let provider = compile(directory.path(), true)?;
    let driver = compile(directory.path(), false)?;
    let mut target = Target::spawn(&driver, &["cmd".as_ref(), provider.as_os_str()], &[])?;
    let ready = target.line(Duration::from_secs(10))?;
    ensure!(ready.starts_with("READY"), "{ready}");
    let (_view, pins, plan, _key) = pin_and_plan(target.pid(), &provider, &["C_GetSlotInfo"])?;
    let mut harness = Harness::start(&plan, target.pid(), &pins)?;
    // Gen 0, three calls: one instance, no churn yet.
    for _ in 0..3 {
        target.command(b'c')?;
    }
    let a = single_join(&pump_until(&mut harness, &target, 3)?)?;
    let gen0_image = harness
        .take_images()
        .first()
        .copied()
        .context("gen0 call image")?;
    // Negative control: nothing queued before the sharer step.
    ensure!(
        harness
            .capture
            .take_reload_not_excluded_for_test()
            .is_empty(),
        "disclosure queued before sharer churn"
    );
    // A CLONE_VM non-thread child mutating the provider in the shared mm:
    // marked at fork, its mutations go to the file's global epoch only.
    let shared_before = harness.session.instance_maps().counters()?;
    let sharer = target.command(b'v')?;
    ensure!(sharer == "SHARER", "{sharer}");
    let shared_after = harness.session.instance_maps().counters()?;
    ensure!(
        shared_after.shared >= shared_before.shared + 2
            && shared_after.global_bumps >= shared_before.global_bumps + 2
            && shared_after.local_bumps == shared_before.local_bumps,
        "CLONE_VM sharer was not globalized: {shared_before:?} -> {shared_after:?}"
    );
    // First scan past the churn: a tainted continuation discloses the
    // identity exactly once, under the frozen label.
    let started = Instant::now();
    let report = harness
        .capture
        .refresh(&mut harness.session, target.pin.clone(), 0)?;
    let elapsed = started.elapsed().as_nanos();
    ensure!(
        report.observations.contains(&ObserveOutcome::Continued),
        "post-churn scan observed no continuation: {report:?}"
    );
    ensure!(
        report.reload_not_excluded.len() == 1,
        "post-churn scan must disclose one identity: {report:?}"
    );
    let disclosure = &report.reload_not_excluded[0];
    ensure!(
        disclosure.label == RELOAD_NOT_EXCLUDED_LABEL
            && disclosure.label == "instance_reload_not_excluded",
        "disclosure must carry the frozen label: {disclosure:?}"
    );
    ensure!(
        disclosure.image == gen0_image,
        "disclosure must name the joined image: {disclosure:?}"
    );
    ensure!(
        disclosure.file_slot == harness.file_slot,
        "disclosure must name the watched slot: {disclosure:?}"
    );
    ensure!(
        disclosure.ids == vec![a],
        "disclosure must name the continued instance: {disclosure:?}"
    );
    harness.record_report(report, elapsed, false);
    // Same-triple refresh: still a continuation, but no re-yield (sticky).
    let started = Instant::now();
    let refresh = harness
        .capture
        .refresh(&mut harness.session, target.pin.clone(), 0)?;
    let elapsed = started.elapsed().as_nanos();
    ensure!(
        refresh.observations.contains(&ObserveOutcome::Continued),
        "refresh observed no continuation: {refresh:?}"
    );
    ensure!(
        refresh.reload_not_excluded.is_empty(),
        "refresh re-yielded the disclosure: {refresh:?}"
    );
    harness.record_report(refresh, elapsed, false);
    // One joined call: the same instance survives the churn.
    target.command(b'c')?;
    let after_sharer = single_join(&pump_until(&mut harness, &target, 1)?)?;
    ensure!(
        after_sharer == a,
        "a sharer's mutation did not continue the instance"
    );
    // Terminal: production drained everything; nothing undisclosed pending.
    ensure!(
        harness
            .capture
            .take_reload_not_excluded_for_test()
            .is_empty(),
        "undrained disclosure pending after the sequence"
    );
    let counters = harness.capture.router().counters();
    let kernel = harness.session.instance_maps().counters()?;
    eprintln!(
        "B17_DRAIN a={a:?} after={after_sharer:?} counters={counters:?} kernel={kernel:?} scans={:?} minted={} sticky={}",
        harness.scan,
        harness.capture.router().instances_minted(),
        harness.session.instance_maps().sticky()?
    );
    Ok(())
}

/// Decision §3c mapping controls that reach the provider file: each must
/// end the old incarnation (new ID) when witnessed, or keep it only when no
/// witness event fired and the mapping set is unchanged; no
/// control may produce a coverage fault (a range the hooks did not see).
#[test]
#[ignore = "privileged: loads BPF, attaches fentry hooks and uprobes"]
fn privileged_instance_mapping_controls_never_join_old_state() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let provider = compile(directory.path(), true)?;
    ensure!(
        std::fs::metadata(&provider)?.len() > 8192,
        "provider too small for the split control"
    );
    let driver = compile(directory.path(), false)?;
    let mut target = Target::spawn(&driver, &["cmd".as_ref(), provider.as_os_str()], &[])?;
    let ready = target.line(Duration::from_secs(10))?;
    ensure!(ready.starts_with("READY"), "{ready}");
    let (_view, pins, plan, _key) = pin_and_plan(target.pid(), &provider, &["C_GetSlotInfo"])?;
    let mut harness = Harness::start(&plan, target.pid(), &pins)?;
    let call = |harness: &mut Harness, target: &mut Target| -> Result<InstanceId> {
        target.command(b'c')?;
        single_join(&pump_until(harness, target, 1)?)
    };
    let bumps = |harness: &Harness| -> Result<u64> {
        Ok(harness.session.instance_maps().counters()?.local_bumps)
    };

    let a = call(&mut harness, &mut target)?;
    target.command(b'p')?;
    let b = call(&mut harness, &mut target)?;
    ensure!(b != a, "extra provider mapping kept the instance");
    // MADV_DONTNEED changes no VMA, but the kernel's zap path calls
    // `uprobe_munmap` for file VMAs: a conservative spurious incarnation
    // (decision §3b), never a join to the old one.
    let before = bumps(&harness)?;
    target.command(b'D')?;
    let dontneed_bumps = bumps(&harness)? - before;
    let after_dontneed = call(&mut harness, &mut target)?;
    ensure!(
        (dontneed_bumps == 0) == (after_dontneed == b),
        "MADV_DONTNEED outcome inconsistent with its {dontneed_bumps} bumps"
    );
    // MAP_FIXED anonymous memory over the provider page.
    let before = bumps(&harness)?;
    target.command(b'F')?;
    ensure!(
        bumps(&harness)? > before,
        "MAP_FIXED replacement was not witnessed"
    );
    let after_fixed = call(&mut harness, &mut target)?;
    ensure!(after_fixed != b, "MAP_FIXED replacement kept the instance");
    // A split-inducing mprotect of a provider mapping.
    target.command(b'q')?;
    let paired = call(&mut harness, &mut target)?;
    ensure!(
        paired != after_fixed,
        "provider pair mapping kept the instance"
    );
    let before = bumps(&harness)?;
    target.command(b's')?;
    let split_bumps = bumps(&harness)? - before;
    let after_split = call(&mut harness, &mut target)?;
    ensure!(
        after_split != paired || split_bumps == 0,
        "inconsistent split outcome"
    );
    target.command(b'Q')?;
    let after_pair = call(&mut harness, &mut target)?;
    ensure!(
        after_pair != after_split,
        "provider pair unmap kept the instance"
    );
    let counters = harness.session.instance_maps().counters()?;
    eprintln!(
        "T3A_CONTROLS ids={:?} dontneed_bumps={dontneed_bumps} split_bumps={split_bumps} counters={counters:?} scans={:?}",
        [
            a,
            b,
            after_dontneed,
            after_fixed,
            paired,
            after_split,
            after_pair
        ],
        harness.scan
    );
    ensure!(harness.false_joins().is_empty());
    ensure!(counters.faults == 0 && harness.misses == 0);
    ensure!(
        harness.session.instance_maps().sticky()? == 0,
        "a control produced a coverage fault"
    );
    Ok(())
}

#[test]
#[ignore = "privileged: same-address reload race against a second calling thread"]
fn privileged_instance_reload_race_has_zero_false_joins() -> Result<()> {
    reload_race(true)?;
    reload_race(false)
}

/// Reloads the provider at the same address while another thread calls it.
/// The kernel cannot say which process of a shared address space changed a
/// mapping, so a reload is told apart only when a scan falls between the
/// reload and the end of the page mapped after it. That scan can also be
/// refused or late: an instance that then stands for two loads must be in the
/// capture's own report of reloads it cannot exclude.
fn reload_race(scan_between: bool) -> Result<()> {
    let reloads: u64 = std::env::var("P11SCOPE_T3A_RELOADS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(100);
    let directory = tempfile::tempdir()?;
    let provider = compile(directory.path(), true)?;
    let driver = compile(directory.path(), false)?;
    let mut target = Target::spawn(&driver, &["cmd".as_ref(), provider.as_os_str()], &[])?;
    let ready = target.line(Duration::from_secs(10))?;
    ensure!(ready.starts_with("READY"), "{ready}");
    let (_view, pins, plan, _key) = pin_and_plan(target.pid(), &provider, &["C_GetSlotInfo"])?;
    let mut harness = Harness::start(&plan, target.pid(), &pins)?;
    target.command(b'R')?;
    let mut same_address = 0u64;
    for _ in 0..reloads {
        for _ in 0..4 {
            harness.pump(&target)?;
            std::thread::sleep(Duration::from_millis(3));
        }
        let reload = target.command(b'r')?;
        let fields: Vec<_> = reload.split_whitespace().collect();
        if fields.len() == 4 && fields[2] == fields[3] {
            same_address += 1;
        }
        // Provider mutations without the call lock: epochs move while racing
        // calls are in flight, so some calls straddle and must be refused.
        target.command(b'p')?;
        if scan_between {
            harness.pump(&target)?;
        }
        target.command(b'P')?;
    }
    let raced = target.command(b'S')?;
    for _ in 0..20 {
        harness.pump(&target)?;
        std::thread::sleep(Duration::from_millis(5));
    }
    let ledger: u64 = raced
        .split_whitespace()
        .skip(1)
        .filter_map(|pair| pair.split_once(':')?.1.parse::<u64>().ok())
        .sum();
    let raced_observed = harness
        .routed
        .iter()
        .filter(|r| r.tag & 0xff00_0000 == TAG_RACE)
        .count();
    let (reported, false_joins): (BTreeMap<_, _>, BTreeMap<_, _>) = harness
        .false_joins()
        .into_iter()
        .partition(|(id, _)| harness.reported_reloads.contains(id));
    let joined = harness
        .routed
        .iter()
        .filter(|r| matches!(r.route, Route::Joined(_)))
        .count();
    let unknown = harness.unknown_reasons();
    let ids = harness.joined_ids();
    let counters = harness.session.instance_maps().counters()?;
    eprintln!(
        "T3A_RELOAD_RACE scan_between={scan_between} reported={} reloads={reloads} same_address={same_address} ledger_calls={ledger} \
         observed={} raced_observed={raced_observed} joined={joined} unknown={unknown:?} ids={} false_joins={} pending={} \
         scans={:?} counters={counters:?} misses={}",
        reported.len(),
        harness.events,
        ids.len(),
        false_joins.len(),
        harness.capture.router().pending_len(),
        harness.scan,
        harness.misses
    );
    ensure!(false_joins.is_empty(), "false joins: {false_joins:?}");
    ensure!(
        scan_between || !reported.is_empty(),
        "no reload went unseen, so its report was not tested"
    );
    ensure!(
        !scan_between || ids.len() as u64 > reloads / 2,
        "scans told only {} loads apart over {reloads} reloads",
        ids.len()
    );
    ensure!(
        harness.events == ledger,
        "observed {} calls, ledger {ledger}",
        harness.events
    );
    ensure!(
        harness.routed.len() as u64 == harness.events
            && harness.capture.router().pending_len() == 0,
        "every call must be joined or explicitly unknown"
    );
    ensure!(
        same_address == reloads,
        "only {same_address}/{reloads} same-address reloads"
    );
    ensure!(joined > 0, "no positive routing at all");
    Ok(())
}
