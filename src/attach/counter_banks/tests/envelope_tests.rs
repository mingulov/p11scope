//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/counter_banks/tests.rs
//! Production envelope sizing tests.

use super::*;

#[test]
fn counter_production_envelope_keeps_base_on_small_hosts() {
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        for cpus in [1usize, 8, 64] {
            let pool = SemanticResourcePool::reference_limit(1024 * 1024 * 1024);
            let spec = super::CounterSpec::for_production(mode, cpus, pool.reserver())
                .expect("spec sizes");
            assert_eq!(
                spec.reservation.retained_bytes,
                128 * 1024 * 1024,
                "{mode:?} P {cpus}: small hosts keep the proven base"
            );
        }
    }
}

#[test]
fn counter_production_envelope_resumes_above_base_on_large_hosts() {
    use crate::attach::AttachBackend;
    use crate::attach::load::BpfLoopVerdict;
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        return;
    }
    assert_eq!(
        env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"),
        "counts-bank-growth-v2,timestamps-bank-growth-v2,latency-bank-growth-v2"
    );
    // P256: the fixed maps exceed the 128 MiB stage base but fit the
    // 256 MiB cap, so the fixed base aborted a start the cap allows.
    let cpus = 256;
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        let pool = SemanticResourcePool::reference_limit(1024 * 1024 * 1024);
        let spec =
            super::CounterSpec::for_production(mode, cpus, pool.reserver()).expect("spec sizes");
        let object = super::counter_object_for_mode(mode);
        let geometry =
            super::production_geometry_for(object, env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"))
                .expect("growth geometry");
        let parsed = aya_obj::Object::parse(object).expect("embedded object parses");
        let floor =
            super::counter_prepare_retained_floor(&parsed, geometry, cpus).expect("floor sizes");
        assert!(
            floor > 128 * 1024 * 1024,
            "{mode:?} P {cpus}: the floor exceeds the base"
        );
        assert_eq!(
            spec.reservation.retained_bytes, floor,
            "{mode:?} P {cpus}: retained resumes to the table-derived floor"
        );
        let prepared = spec
            .prepare_with_probe_and_cpus(
                AttachBackend::Singles,
                || BpfLoopVerdict::Available,
                Some(cpus),
            )
            .expect("the sized spec prepares");
        assert_eq!(prepared.banks.geometry_mode(), mode);
    }
}

#[test]
fn counter_production_envelope_impossible_hosts_keep_memory_limit_refusal() {
    use crate::attach::AttachBackend;
    use crate::attach::load::BpfLoopVerdict;
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        return;
    }
    assert_eq!(
        env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"),
        "counts-bank-growth-v2,timestamps-bank-growth-v2,latency-bank-growth-v2"
    );
    let pool = SemanticResourcePool::reference_limit(1024 * 1024 * 1024);
    let cpus = 100_000;
    let spec = super::CounterSpec::for_production(CounterMode::Counts, cpus, pool.reserver())
        .expect("spec sizes");
    assert!(
        spec.reservation.retained_bytes > 256 * 1024 * 1024,
        "the sized envelope names the unaffordable floor"
    );
    let Err(error) = spec.prepare_with_probe_and_cpus(
        AttachBackend::Singles,
        || BpfLoopVerdict::Available,
        Some(cpus),
    ) else {
        panic!("an impossible host must refuse preparation");
    };
    let text = format!("{error:#}");
    assert!(
        text.starts_with("counter-memory-limit:"),
        "impossible hosts refuse with the cap token: {text}"
    );
}

#[test]
fn counter_budgets_view_reports_all_legs() {
    use crate::attach::AttachBackend;
    use crate::attach::load::BpfLoopVerdict;
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        return;
    }
    let pool = SemanticResourcePool::reference_limit(1024 * 1024 * 1024);
    let spec = super::CounterSpec::for_production(CounterMode::Counts, 8, pool.reserver())
        .expect("spec sizes");
    let prepared = spec
        .prepare_with_probe_and_cpus(
            AttachBackend::Singles,
            || BpfLoopVerdict::Available,
            Some(8),
        )
        .expect("spec prepares");
    let view = prepared.banks.budgets(0).expect("budgets");
    assert_eq!(view.endpoints.published, 0);
    assert_eq!(view.endpoints.holes, 0);
    assert_eq!(view.endpoints.ceiling, 8192);
    assert_eq!(view.rv_keys.used, 0);
    assert_eq!(view.rv_keys.limit, 65536);
    assert_eq!(view.start.limit, 16384);
    assert_eq!(view.fd.projected, 1);
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes one initialized rlimit value; no change.
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
        0
    );
    assert_eq!(
        view.fd.soft,
        (limit.rlim_cur != libc::RLIM_INFINITY).then_some(limit.rlim_cur)
    );
    assert_eq!(
        view.memory.charged,
        super::counter_fixed_map_bytes(8).unwrap()
    );
    assert!(
        view.memory.charged <= view.memory.limit,
        "charged must stay within the kernel-map cap"
    );
    // A staged 512-endpoint plan projects the 1,026-FD first stage.
    let mut history = plan(512);
    let mut io = GrowthIo::new(&pool);
    io.cpus = 8;
    let envelope = super::estimate_counter_stage_reservation(
        CounterMode::Counts,
        16,
        512,
        &history.slots,
        0,
        512,
        0,
        8,
        1,
        0,
        None,
    )
    .unwrap();
    let mut directory = prepared.banks.directory.lock().expect("directory lock");
    assert!(matches!(
        directory.stage_with(&mut io, &mut history, envelope, &pool.reserver()),
        super::BankPublication::Published { extent, .. }
            if extent.first == 0 && extent.end == 512
    ));
    drop(directory);
    let staged = prepared.banks.budgets(0).expect("staged budgets");
    assert_eq!(staged.endpoints.published, 512);
    assert_eq!(staged.fd.projected, 1026);
    assert!(staged.memory.charged <= staged.memory.limit);
}
