//! SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Scopebase family mapping for lane X1 (identity `file`).
//!
//! Provenance: `github.com/mingulov/scopebase` commit
//! `06989968b3574186718eadccee51fb2f970e8033` (Apache-2.0),
//! `docs/research/2026-10-17-shared-libraries/regression-catalog.json`
//! (H01-H33) and `crates/scopebase-testkit/tests/filesystem_cells.rs`
//! (FS01-FS10). Titles below paraphrase each catalog short contract.
//! Each family maps to its covering test in this crate or records why
//! it cannot apply to X1. The central
//! `architecture/scopebase-families.toml` stays integrator-owned;
//! this table is the lane-local record the plan row requires. The
//! completeness test below fails if a family id goes missing.

/// One catalog family (`H01`-`H33`) or filesystem recipe
/// (`FS01`-`FS10`): its covering test, or why X1 cannot cover it.
struct Family {
    id: &'static str,
    title: &'static str,
    /// `Some(test)` names the covering test in this crate;
    /// `None` with a `why` records non-applicability.
    test: Option<&'static str>,
    why: &'static str,
}

const FAMILIES: &[Family] = &[
    Family {
        id: "H01",
        title: "exec image lineage",
        test: None,
        why: "process/exe lineage belongs to X4 (exe identity); file keys carry no image lineage",
    },
    Family {
        id: "H02",
        title: "pidfd acquisition races",
        test: None,
        why: "process observation belongs to X2 (process keys); no pidfd surface in file keys",
    },
    Family {
        id: "H03",
        title: "session/map domains and generations",
        test: None,
        why: "token/generation/retirement model belongs to X2/X4 session identity; X1 has no tokens",
    },
    Family {
        id: "H04",
        title: "held files survive replacement/unlink/aliases",
        test: Some(
            "scopebase_rewrite_changes_the_pin, scopebase_rename_keeps_the_mapped_object, scopebase_deleted_name_marks_the_row_and_keeps_the_fd, scopebase_hardlink_alias_shares_identity",
        ),
        why: "covered",
    },
    Family {
        id: "H05",
        title: "tagged stat/mount/namespace/maps identities",
        test: Some(
            "scopebase_wrong_file_range_is_key_mismatch, scopebase_retained_reuse_follows_filesystem_eligibility, scopebase_empty_file_has_no_mappable_bytes, scopebase_map_files_observation_holds_its_object, scopebase_*_maps_*_fixture tests",
        ),
        why: "covered; mount/namespace tags belong to X3",
    },
    Family {
        id: "H06",
        title: "bounded reads",
        test: Some("scopebase_finite_budget_refuses_past_its_cap"),
        why: "covered for the probe reader's budget; growth/truncation barriers need a re-read protocol X1 has not",
    },
    Family {
        id: "H07",
        title: "eBPF relocation resolution",
        test: None,
        why: "BPF loader: p11scope does not share it (plan A15 drops BPF families)",
    },
    Family {
        id: "H08",
        title: "CO-RE and task-storage shapes",
        test: None,
        why: "BPF type shapes: p11scope does not share them (plan A15)",
    },
    Family {
        id: "H09",
        title: "concurrent uprobe isolation",
        test: None,
        why: "BPF uprobes: p11scope does not share them (plan A15)",
    },
    Family {
        id: "H10",
        title: "object-graph transformation",
        test: None,
        why: "transformation framework over calls/callbacks: no counterpart in file keys",
    },
    Family {
        id: "H11",
        title: "bounded BTF queries",
        test: None,
        why: "BTF queries: p11scope does not share them (plan A15)",
    },
    Family {
        id: "H12",
        title: "bounded ring consumption",
        test: None,
        why: "ring transport: p11scope does not share it (plan A15)",
    },
    Family {
        id: "H13",
        title: "held ring bytes delivery",
        test: None,
        why: "ring transport: p11scope does not share it (plan A15)",
    },
    Family {
        id: "H14",
        title: "ring writer slots",
        test: None,
        why: "ring/BPF writer arbitration: p11scope does not share it (plan A15)",
    },
    Family {
        id: "H15",
        title: "per-CPU insertion identity",
        test: None,
        why: "per-CPU BPF ABI lanes: p11scope does not share them (plan A15)",
    },
    Family {
        id: "H16",
        title: "per-CPU buffer topology",
        test: None,
        why: "per-CPU BPF buffers: p11scope does not share them (plan A15)",
    },
    Family {
        id: "H17",
        title: "loss signaling",
        test: None,
        why: "capture loss accounting: no accounting surface in file keys",
    },
    Family {
        id: "H18",
        title: "final settlement predicates",
        test: None,
        why: "capture finalization predicates: no counterpart in file keys",
    },
    Family {
        id: "H19",
        title: "retirement ownership",
        test: None,
        why: "ownership-transfer tickets have no X1 counterpart; the keep-original-file shape is covered under H04",
    },
    Family {
        id: "H20",
        title: "stalled setup cancellation",
        test: None,
        why: "capture coordination: no counterpart in file keys",
    },
    Family {
        id: "H21",
        title: "attach isolation",
        test: None,
        why: "BPF attach orchestration: p11scope does not share it (plan A15)",
    },
    Family {
        id: "H22",
        title: "capability evidence discipline",
        test: None,
        why: "meta-family (admitted positives plus active excluded negatives per capability); satisfied by the lane's differential tests plus mutation sweeps rather than an imported test",
    },
    Family {
        id: "H23",
        title: "receipt parsing",
        test: None,
        why: "evidence-receipt format: no receipt surface in X1",
    },
    Family {
        id: "H24",
        title: "construction/replay invariants",
        test: None,
        why: "builder/replay layer: file keys are plain constructors with no construction protocol",
    },
    Family {
        id: "H25",
        title: "unknown/generation identity separation",
        test: None,
        why: "identity generations: file keys have no generation or unknown-identity model",
    },
    Family {
        id: "H26",
        title: "independent-facts accounting",
        test: None,
        why: "aggregation accounting: no counterpart in file keys",
    },
    Family {
        id: "H27",
        title: "snapshot/metric discipline",
        test: None,
        why: "observability snapshots: no counterpart in file keys",
    },
    Family {
        id: "H28",
        title: "native retained-view lifetimes",
        test: None,
        why: "FFI retained views: X1 has no FFI boundary; mapping lifetimes are plain Rust Drop",
    },
    Family {
        id: "H29",
        title: "atomic RMW",
        test: None,
        why: "concurrency primitive: no atomics in file keys",
    },
    Family {
        id: "H30",
        title: "compiler profile selection",
        test: None,
        why: "toolchain family; the lane pins its release toolchain instead",
    },
    Family {
        id: "H31",
        title: "AtomicLoad instruction selection",
        test: None,
        why: "toolchain/BPF family: p11scope does not share it (plan A15)",
    },
    Family {
        id: "H32",
        title: "BTF debug-record preservation",
        test: None,
        why: "BTF debug records: p11scope does not share them (plan A15)",
    },
    Family {
        id: "H33",
        title: "license separation",
        test: None,
        why: "packaging meta-family; the lane honors it via SPDX headers plus PROVENANCE.md",
    },
    Family {
        id: "FS01",
        title: "ext4 control: alias, rename, delete",
        test: Some(
            "scopebase_hardlink_alias_shares_identity, scopebase_rename_keeps_the_mapped_object, scopebase_deleted_name_marks_the_row_and_keeps_the_fd",
        ),
        why: "covered; custody shapes are filesystem-independent, the loop-ext4 cell stays unprovisioned",
    },
    Family {
        id: "FS02",
        title: "btrfs stat-vs-maps split",
        test: Some("scopebase_stat_vs_maps_renders_like_for_like"),
        why: "covered as a live-shape vector; subvolume provisioning stays out of reach",
    },
    Family {
        id: "FS03",
        title: "colliding raw maps keys",
        test: None,
        why: "needs btrfs subvolume/snapshot provisioning (privileged TT04 cell); collision coverage stays on the recorded row vector",
    },
    Family {
        id: "FS04",
        title: "overlay xino=off aligned identity",
        test: None,
        why: "needs a provisioned overlay mount (privileged); overlay shapes stay transcribed",
    },
    Family {
        id: "FS05",
        title: "overlay xino=on composed inodes",
        test: None,
        why: "needs a provisioned overlay mount (privileged); overlay shapes stay transcribed",
    },
    Family {
        id: "FS06",
        title: "copy-up trigger",
        test: None,
        why: "needs a provisioned overlay mount (privileged)",
    },
    Family {
        id: "FS07",
        title: "overlay metacopy profile",
        test: None,
        why: "needs a provisioned overlay mount (privileged)",
    },
    Family {
        id: "FS08",
        title: "wrong-view and churn legs",
        test: None,
        why: "needs mount namespaces plus bind/unmount choreography (privileged)",
    },
    Family {
        id: "FS09",
        title: "real denials",
        test: None,
        why: "X1 takes held fds, so path-open denial is the caller's layer; refusal paths stay differentially covered",
    },
    Family {
        id: "FS10",
        title: "syscall audit",
        test: None,
        why: "audit-harness property; X1 has no audited syscall surface of its own",
    },
];

#[test]
fn every_scopebase_family_is_mapped() {
    // H01-H33 plus FS01-FS10, each exactly once, each either covered
    // by a named test or carrying its non-applicability reason.
    let mut ids: Vec<&str> = FAMILIES.iter().map(|family| family.id).collect();
    ids.sort_unstable();
    let mut expected: Vec<String> = (1..=33).map(|n| format!("H{n:02}")).collect();
    expected.extend((1..=10).map(|n| format!("FS{n:02}")));
    expected.sort();
    assert_eq!(
        ids, expected,
        "the table must enumerate every family exactly once"
    );
    for family in FAMILIES {
        match family.test {
            Some(tests) => assert!(!tests.is_empty(), "{} names no test", family.id),
            None => assert!(!family.why.is_empty(), "{} carries no reason", family.id),
        }
        assert!(!family.title.is_empty(), "{} carries no title", family.id);
    }
    let covered = FAMILIES
        .iter()
        .filter(|family| family.test.is_some())
        .count();
    assert_eq!(
        covered, 5,
        "H04/H05/H06/FS01/FS02 covered; update the count with the table"
    );
}
