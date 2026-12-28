//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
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
