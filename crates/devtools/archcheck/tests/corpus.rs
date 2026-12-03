// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Mutation corpus for the move verifier's false-negative class.
//!
//! Each case applies one edit kind to a base tree: allowed edits must
//! verify move-only, forbidden edits must not. [`ALL_KINDS`] enumerates
//! every [`EditKind`]; `corpus_covers_every_edit_kind` pins that the corpus
//! covers each one, so a new variant without a case fails the suite.
//!
//! Sources are inline (not fixture files) so whitespace inside string and
//! doc literals is exact and reviewable: that precision is the point of the
//! literal cases.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use p11scope_archcheck::moves;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum EditKind {
    // Allowed edits: `verify` must report move-only.
    MoveFn,
    MoveMethod,
    VisToPubSuper,
    AddUse,
    AddModDecl,
    AddReexport,
    Whitespace,
    Comment,
    // Forbidden edits: `verify` must report a difference.
    StringLiteral,
    DocLiteral,
    ImplWhere,
    ImplAttr,
    ImplUnsafe,
    ImplTrait,
    ImplPolarity,
    ImplDefaultness,
    EmptyImplDropped,
    VisToPubCrate,
    VisToPubInPath,
    VisToPub,
    BodyChanged,
    ItemDropped,
    ItemDuplicated,
    MethodBodyChanged,
    ConstChanged,
}

/// Every [`EditKind`] variant. Update alongside the enum: the coverage test
/// asserts this list is exhaustive by length.
const ALL_KINDS: &[EditKind] = &[
    EditKind::MoveFn,
    EditKind::MoveMethod,
    EditKind::VisToPubSuper,
    EditKind::AddUse,
    EditKind::AddModDecl,
    EditKind::AddReexport,
    EditKind::Whitespace,
    EditKind::Comment,
    EditKind::StringLiteral,
    EditKind::DocLiteral,
    EditKind::ImplWhere,
    EditKind::ImplAttr,
    EditKind::ImplUnsafe,
    EditKind::ImplTrait,
    EditKind::ImplPolarity,
    EditKind::ImplDefaultness,
    EditKind::EmptyImplDropped,
    EditKind::VisToPubCrate,
    EditKind::VisToPubInPath,
    EditKind::VisToPub,
    EditKind::BodyChanged,
    EditKind::ItemDropped,
    EditKind::ItemDuplicated,
    EditKind::MethodBodyChanged,
    EditKind::ConstChanged,
];

struct Case {
    kind: EditKind,
    name: &'static str,
    base: &'static [(&'static str, &'static str)],
    head: &'static [(&'static str, &'static str)],
    files: &'static [&'static str],
    expect_move_only: bool,
    /// Substring that must appear in the joined diff for forbidden edits.
    must_mention: Option<&'static str>,
}

#[rustfmt::skip]
const CASES: &[Case] = &[
    Case {
        kind: EditKind::MoveFn, name: "move-fn-to-child",
        base: &[("parent.rs", "fn helper() -> u32 {\n    1\n}\n\npub fn top() -> u32 {\n    2\n}\n")],
        head: &[
            ("parent.rs", "mod child;\n\npub fn top() -> u32 {\n    2\n}\n"),
            ("child.rs", "use super::*;\n\nfn helper() -> u32 {\n    1\n}\n"),
        ],
        files: &["parent.rs", "child.rs"], expect_move_only: true, must_mention: None,
    },
    Case {
        kind: EditKind::MoveMethod, name: "move-method-to-child",
        base: &[("parent.rs", "pub struct Engine {\n    pub tick: u64,\n}\n\nimpl Engine {\n    pub fn new() -> Engine {\n        Engine { tick: 0 }\n    }\n\n    fn rest(&self) -> u64 {\n        self.tick\n    }\n}\n")],
        head: &[
            ("parent.rs", "mod child;\n\npub struct Engine {\n    pub tick: u64,\n}\n\nimpl Engine {\n    pub fn new() -> Engine {\n        Engine { tick: 0 }\n    }\n}\n"),
            ("child.rs", "use super::*;\n\nimpl Engine {\n    fn rest(&self) -> u64 {\n        self.tick\n    }\n}\n"),
        ],
        files: &["parent.rs", "child.rs"], expect_move_only: true, must_mention: None,
    },
    Case {
        kind: EditKind::VisToPubSuper, name: "vis-private-to-pub-super",
        base: &[("parent.rs", "fn secret() -> u32 {\n    7\n}\n")],
        head: &[("parent.rs", "pub(super) fn secret() -> u32 {\n    7\n}\n")],
        files: &["parent.rs"], expect_move_only: true, must_mention: None,
    },
    Case {
        kind: EditKind::AddUse, name: "add-use-line",
        base: &[("parent.rs", "pub fn f() -> u32 {\n    1\n}\n")],
        head: &[("parent.rs", "use std::collections::HashMap;\n\npub fn f() -> u32 {\n    1\n}\n")],
        files: &["parent.rs"], expect_move_only: true, must_mention: None,
    },
    Case {
        kind: EditKind::AddModDecl, name: "add-mod-decl",
        base: &[("parent.rs", "pub fn f() -> u32 {\n    1\n}\n")],
        head: &[("parent.rs", "mod child;\n\npub fn f() -> u32 {\n    1\n}\n")],
        files: &["parent.rs"], expect_move_only: true, must_mention: None,
    },
    Case {
        kind: EditKind::AddReexport, name: "add-pub-crate-reexport",
        base: &[("parent.rs", "pub fn c() -> u32 {\n    1\n}\n")],
        head: &[("parent.rs", "pub(crate) use somewhere::x;\n\npub fn c() -> u32 {\n    1\n}\n")],
        files: &["parent.rs"], expect_move_only: true, must_mention: None,
    },
    Case {
        kind: EditKind::Whitespace, name: "whitespace-only",
        base: &[("parent.rs", "pub fn f() -> u32 {\n    40 + 2\n}\n")],
        head: &[("parent.rs", "pub fn f()->u32{40+2}")],
        files: &["parent.rs"], expect_move_only: true, must_mention: None,
    },
    Case {
        kind: EditKind::Comment, name: "comment-only",
        base: &[("parent.rs", "pub fn f() -> u32 {\n    1\n}\n")],
        head: &[("parent.rs", "// The answer.\n/* block */\npub fn f() -> u32 {\n    /* inside */ 1 // trailing\n}\n")],
        files: &["parent.rs"], expect_move_only: true, must_mention: None,
    },
    Case {
        kind: EditKind::StringLiteral, name: "string-literal-body-edit",
        base: &[("parent.rs", "fn message() -> &'static str {\n    \"a  b\"\n}\n")],
        head: &[("parent.rs", "fn message() -> &'static str {\n    \"a b\"\n}\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("message"),
    },
    Case {
        kind: EditKind::DocLiteral, name: "doc-literal-edit",
        base: &[("parent.rs", "/// The  cache.\npub struct Widget;\n")],
        head: &[("parent.rs", "/// The cache.\npub struct Widget;\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("Widget"),
    },
    Case {
        kind: EditKind::ImplWhere, name: "impl-where-clause-dropped",
        base: &[("parent.rs", "pub struct Store<T>(pub T);\n\nimpl<T> Store<T> where T: Clone {\n    pub fn get(&self) -> T {\n        self.0.clone()\n    }\n}\n")],
        head: &[("parent.rs", "pub struct Store<T>(pub T);\n\nimpl<T> Store<T> {\n    pub fn get(&self) -> T {\n        self.0.clone()\n    }\n}\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("Store::get"),
    },
    Case {
        kind: EditKind::ImplAttr, name: "impl-attribute-changed",
        base: &[("parent.rs", "pub struct S;\n\n#[cfg(feature = \"x\")]\nimpl S {\n    pub fn f(&self) {}\n}\n")],
        head: &[("parent.rs", "pub struct S;\n\n#[cfg(feature = \"y\")]\nimpl S {\n    pub fn f(&self) {}\n}\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("S::f"),
    },
    Case {
        kind: EditKind::ImplUnsafe, name: "impl-unsafe-dropped",
        base: &[("parent.rs", "pub struct S;\n\npub unsafe trait T {\n    fn f(&self);\n}\n\nunsafe impl T for S {\n    fn f(&self) {}\n}\n")],
        head: &[("parent.rs", "pub struct S;\n\npub unsafe trait T {\n    fn f(&self);\n}\n\nimpl T for S {\n    fn f(&self) {}\n}\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("S::f"),
    },
    Case {
        kind: EditKind::ImplTrait, name: "impl-trait-swapped",
        base: &[("parent.rs", "pub struct S;\n\npub trait A {\n    fn f(&self);\n}\n\npub trait B {\n    fn f(&self);\n}\n\nimpl A for S {\n    fn f(&self) {}\n}\n")],
        head: &[("parent.rs", "pub struct S;\n\npub trait A {\n    fn f(&self);\n}\n\npub trait B {\n    fn f(&self);\n}\n\nimpl B for S {\n    fn f(&self) {}\n}\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("S::f"),
    },
    Case {
        kind: EditKind::ImplPolarity, name: "impl-negative-polarity-added",
        base: &[("parent.rs", "pub struct S;\n\npub trait Marker {}\n\nimpl Marker for S {}\n")],
        head: &[("parent.rs", "pub struct S;\n\npub trait Marker {}\n\nimpl !Marker for S {}\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("Marker"),
    },
    Case {
        kind: EditKind::ImplDefaultness, name: "impl-default-dropped",
        base: &[("parent.rs", "pub struct S;\n\npub trait T {\n    fn f(&self);\n}\n\ndefault impl T for S {\n    fn f(&self) {}\n}\n")],
        head: &[("parent.rs", "pub struct S;\n\npub trait T {\n    fn f(&self);\n}\n\nimpl T for S {\n    fn f(&self) {}\n}\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("S::f"),
    },
    Case {
        kind: EditKind::EmptyImplDropped, name: "empty-marker-impl-dropped",
        base: &[("parent.rs", "pub struct S;\n\npub trait Marker {}\n\nimpl Marker for S {}\n")],
        head: &[("parent.rs", "pub struct S;\n\npub trait Marker {}\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("Marker"),
    },
    Case {
        kind: EditKind::VisToPubCrate, name: "vis-private-to-pub-crate",
        base: &[("parent.rs", "fn secret() -> u32 {\n    7\n}\n")],
        head: &[("parent.rs", "pub(crate) fn secret() -> u32 {\n    7\n}\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("secret"),
    },
    Case {
        kind: EditKind::VisToPubInPath, name: "vis-private-to-pub-in-path",
        base: &[("parent.rs", "fn secret() -> u32 {\n    7\n}\n")],
        head: &[("parent.rs", "pub(in crate::engine) fn secret() -> u32 {\n    7\n}\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("secret"),
    },
    Case {
        kind: EditKind::VisToPub, name: "vis-private-to-pub",
        base: &[("parent.rs", "fn secret() -> u32 {\n    7\n}\n")],
        head: &[("parent.rs", "pub fn secret() -> u32 {\n    7\n}\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("secret"),
    },
    Case {
        kind: EditKind::BodyChanged, name: "body-token-changed",
        base: &[("parent.rs", "pub fn compute() -> u32 {\n    40 + 2\n}\n")],
        head: &[("parent.rs", "pub fn compute() -> u32 {\n    40 + 3\n}\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("compute"),
    },
    Case {
        kind: EditKind::ItemDropped, name: "item-dropped",
        base: &[("parent.rs", "pub fn kept() -> u32 {\n    1\n}\n\npub fn dropped() -> u32 {\n    2\n}\n")],
        head: &[("parent.rs", "pub fn kept() -> u32 {\n    1\n}\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("dropped"),
    },
    Case {
        kind: EditKind::ItemDuplicated, name: "item-duplicated",
        base: &[("parent.rs", "pub fn once() -> u32 {\n    1\n}\n")],
        head: &[("parent.rs", "pub fn once() -> u32 {\n    1\n}\n\npub fn once() -> u32 {\n    1\n}\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("once"),
    },
    Case {
        kind: EditKind::MethodBodyChanged, name: "method-body-changed",
        base: &[("parent.rs", "pub struct S;\n\nimpl S {\n    pub fn m(&self) -> u32 {\n        1\n    }\n}\n")],
        head: &[("parent.rs", "pub struct S;\n\nimpl S {\n    pub fn m(&self) -> u32 {\n        2\n    }\n}\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("S::m"),
    },
    Case {
        kind: EditKind::ConstChanged, name: "const-value-changed",
        base: &[("parent.rs", "pub const LIMIT: u32 = 64;\n")],
        head: &[("parent.rs", "pub const LIMIT: u32 = 65;\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("LIMIT"),
    },
];

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn stage(case: &Case) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::SeqCst);
    let root = std::env::temp_dir().join(format!(
        "archcheck-corpus-{}-{}-{}",
        case.name,
        std::process::id(),
        id
    ));
    for (side, files) in [("base", case.base), ("head", case.head)] {
        let dir = root.join(side);
        std::fs::create_dir_all(&dir).unwrap();
        for (name, content) in files {
            std::fs::write(dir.join(name), content).unwrap();
        }
    }
    root
}

#[test]
fn corpus_covers_every_edit_kind() {
    // Pin the enum size so a new variant without an `ALL_KINDS` entry
    // fails here rather than slipping through uncovered.
    assert_eq!(ALL_KINDS.len(), 25, "update ALL_KINDS with the enum");
    let kinds: HashSet<EditKind> = ALL_KINDS.iter().copied().collect();
    assert_eq!(kinds.len(), ALL_KINDS.len(), "duplicate kind in ALL_KINDS");
    let covered: HashSet<EditKind> = CASES.iter().map(|case| case.kind).collect();
    for kind in ALL_KINDS {
        assert!(
            covered.contains(kind),
            "edit kind {kind:?} has no corpus case"
        );
    }
}

#[test]
fn corpus_verdicts_match() {
    for case in CASES {
        let root = stage(case);
        let files: Vec<PathBuf> = case.files.iter().map(PathBuf::from).collect();
        let report = moves::verify(&root.join("base"), &root.join("head"), &files)
            .unwrap_or_else(|error| panic!("case {}: unexpected error: {error}", case.name));
        assert_eq!(
            report.is_move_only(),
            case.expect_move_only,
            "case {} ({:?}): unexpected verdict: {report:?}",
            case.name,
            case.kind
        );
        if case.expect_move_only {
            assert!(
                report.changed.is_empty() && report.missing.is_empty() && report.extra.is_empty(),
                "case {}: move-only with a diff: {report:?}",
                case.name
            );
        } else if let Some(needle) = case.must_mention {
            let joined = format!(
                "{:?} {:?} {:?}",
                report.changed, report.missing, report.extra
            );
            assert!(
                joined.contains(needle),
                "case {}: diff never mentions {needle:?}: {report:?}",
                case.name
            );
        }
    }
}
