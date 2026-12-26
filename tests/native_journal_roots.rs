//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Actual private journal roots and their emitted native call graph.

#[path = "../build_support/clang.rs"]
mod clang;
#[path = "native_journal_roots/native.rs"]
mod native;
#[path = "native_journal_roots/records.rs"]
mod records;
#[path = "../crates/ebpf/src/journal_roots.rs"]
mod root_writers;
#[path = "../src/test_support/split_sources.rs"]
mod split_sources;

/// Privacy (spec §8, allowlist-v3 named positions) and counted loss of the
/// length evidence. The entry fill and the relay fill read call arguments
/// only through the shared guarded call, masked by the descriptor; the relay
/// reads nothing before it has found its pending row. A lost stash is counted,
/// and the return removes the row whatever it decides.
///
/// This reads the source: which argument a probe reads is not visible in the
/// built object at a sensible cost. ebpf-common tests what the shared call
/// reads for each mask.
#[test]
fn length_evidence_reads_only_masked_arguments_and_counts_its_losses() {
    let source = split_sources::read("crates/ebpf/src/journal_roots.rs")
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("//"))
        .collect::<Vec<_>>()
        .join(" ");
    let body = |from: &str, to: &str| {
        let tail = &source[source
            .find(from)
            .unwrap_or_else(|| panic!("missing {from}"))..];
        &tail[..tail.find(to).unwrap_or_else(|| panic!("missing {to}"))]
    };
    let in_order = |code: &str, steps: &[&str]| {
        let mut at = 0;
        for step in steps {
            let found = code[at..].find(step);
            at += found.unwrap_or_else(|| panic!("missing or out of order: {step}")) + step.len();
        }
    };
    let read = "acquire_length_entry_args!(arg_u64, ctx, layout, mask, words, present);";
    let mask = "let mask = length_entry_fetch_mask(descriptor);";
    assert_eq!(
        source.matches("arg_u64").count(),
        source.matches(read).count()
    );
    assert_eq!(source.matches(read).count(), 2);
    in_order(
        body("fn relay_length_entry(", "fn stash_length_entry("),
        &[
            "if !length_relay_source(descriptor) { return; }",
            "if pending.ev_flags != EV_FLAG_RELAY_PENDING { return; }",
            mask,
            read,
        ],
    );
    let stash = body("fn stash_length_entry(", "fn p11_return_journal_length(");
    let counted = "if EVIDENCE_START.insert(key, &row, 0).is_err() { \
                   bump_evidence(EVIDENCE_LENGTH_INSERT_FAILURES); }";
    in_order(stash, &[mask, counted, read, counted]);
    let trailer = &source[source
        .find("fn length_trailer_for_return")
        .expect("trailer")..];
    in_order(
        trailer,
        &[
            "let _ = EVIDENCE_START.remove(key);",
            "bump_evidence(EVIDENCE_LENGTH_STASH_MISMATCHES)",
        ],
    );
}
