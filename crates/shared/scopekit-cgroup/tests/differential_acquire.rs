//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Differential test: the ported endpoint engine against the recorded oracle
//! outcomes (`tests/corpus/acquire.txt`, captured from the real
//! `acquire_endpoint_sample` over scripted sources; see `ORACLE.md`).
//!
//! Every vector pins `opens`/`reads`/`peak` alongside the outcome, so the
//! test proves the port drove the same script the oracle drove — including
//! the 16 KiB + 1 probe boundary, gate order, and mid-read flips.

#[path = "support/codec.rs"]
mod codec;
#[path = "support/scripted.rs"]
mod scripted;

use scopekit_cgroup::acquire::acquire_endpoint_sample;
use scopekit_cgroup::membership::CgroupMembership;
use std::collections::VecDeque;

fn fmt_membership(membership: CgroupMembership) -> String {
    let container = membership.container.map_or("-".to_owned(), |hint| {
        format!("{}:{:?}", hint.id.as_str(), hint.runtime)
    });
    let pod = membership
        .pod
        .map_or("-".to_owned(), |hint| hint.uid.as_str().to_owned());
    let reason = membership
        .reason
        .map_or("-".to_owned(), |r| format!("{r:?}"));
    format!(
        "st={:?} rs={reason} ct={container} pod={pod}",
        membership.status
    )
}

#[test]
fn acquire_corpus_replays_oracle_outcomes() {
    let text = include_str!("corpus/acquire.txt");
    let mut replayed = 0;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (input, recorded) = codec::split_line(line);
        let (case, pairs) = codec::parse_input(input, 'a');
        let shared =
            scripted::Shared::new(scripted::parse_deadline(codec::get_or(&pairs, "dl", "far")));
        shared.liveness.set(scripted::parse_liveness(codec::get_or(
            &pairs, "live", "alive",
        )));
        if codec::get_or(&pairs, "cancel", "never") == "before" {
            shared.cancelled.set(true);
        }
        let open =
            |key: &str, data_key: &str, steps_key: &str| match codec::get_or(&pairs, key, "ok") {
                "ok" => Some((
                    codec::expand(codec::get(&pairs, data_key)),
                    scripted::parse_steps(codec::get_or(&pairs, steps_key, "D*,E")),
                )),
                "fail" => None,
                other => panic!("bad {key} {other:?}"),
            };
        let mut source = scripted::ScriptedSource {
            shared: shared.clone(),
            scripts: VecDeque::from([open("open1", "d1", "r1"), open("open2", "d2", "r2")]),
            opens: 0,
        };
        let result = acquire_endpoint_sample(&mut source);
        assert_eq!(
            shared.live.get(),
            0,
            "case {case}: handles leak past the sample"
        );
        let counters = format!(
            "opens={} reads={} peak={}",
            source.opens,
            shared.reads.get(),
            shared.peak.get()
        );
        let fresh = match result {
            Ok(sample) => {
                assert!(
                    sample.started <= sample.ended,
                    "case {case}: inverted sample interval"
                );
                assert_eq!(
                    format!("{:?}", sample.validity),
                    "EndpointSampleOnly",
                    "case {case}: validity must stay endpoint-only"
                );
                assert_eq!(
                    format!("{:?}", sample.numeric),
                    "NamespaceUnresolved",
                    "case {case}: numeric provenance must stay absent"
                );
                format!("ok {} {counters}", fmt_membership(sample.membership))
            }
            Err(refusal) => format!("err={refusal:?} {counters}"),
        };
        assert_eq!(fresh, recorded, "acquire case {case}");
        replayed += 1;
    }
    assert_eq!(replayed, 28, "every corpus vector must replay");
}
