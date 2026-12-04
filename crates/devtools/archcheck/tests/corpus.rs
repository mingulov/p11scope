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
//! literal cases. The formerly refused constructs (inline inner
//! attributes, `#[path]` on inline modules, malformed `#[path]` values,
//! macro-shaped modules, block declarations) resolve through
//! rust-analyzer now: identical sides verify move-only, changed sides
//! report a difference.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use p11scope_archcheck::{ArchError, RefusalKind, moves};

/// The edit-kind table: the single source of truth. Adding a kind means
/// adding one row here; the enum and [`ALL_KINDS`] update atomically, the
/// hand-written [`edit_kind_name`] match below fails to compile until its
/// arm is added, and `corpus_covers_every_edit_kind` fails until a case
/// covers it.
macro_rules! edit_kinds {
    ($( $variant:ident ),* $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        enum EditKind {
            $( $variant ),*
        }

        /// Every [`EditKind`] variant, generated with the enum.
        const ALL_KINDS: &[EditKind] = &[ $( EditKind::$variant ),* ];
    };
}

edit_kinds! {
    // Allowed edits: `verify` must report move-only.
    MoveFn,
    MoveMethod,
    VisToPubSuper,
    AddUse,
    ModDeclNewFile,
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
    InlineModAttr,
    InlineModMove,
    FileInnerAttr,
    ExternAbi,
    ExternAttr,
    ExternUnsafe,
    EmptyExternDropped,
    ExternCrateRenamed,
    LoneModDecl,
    BaseDeclNewFile,
    FileDeleted,
    ModDeclAttr,
    ModVisChanged,
    MoveIntoExistingModule,
    // Formerly refused constructs: rust-analyzer resolves them exactly,
    // so identical sides verify move-only and changed sides report a
    // difference (`verify` never returns `Unsupported` for them).
    InlineModInnerAttr,
    PathOnInline,
    MalformedPath,
    MacroMod,
    DeclInBlock,
}

/// Display name per kind. Deliberately exhaustive with no wildcard: adding
/// an [`EditKind`] row breaks compilation here until the arm is added.
fn edit_kind_name(kind: EditKind) -> &'static str {
    match kind {
        EditKind::MoveFn => "MoveFn",
        EditKind::MoveMethod => "MoveMethod",
        EditKind::VisToPubSuper => "VisToPubSuper",
        EditKind::AddUse => "AddUse",
        EditKind::ModDeclNewFile => "ModDeclNewFile",
        EditKind::AddReexport => "AddReexport",
        EditKind::Whitespace => "Whitespace",
        EditKind::Comment => "Comment",
        EditKind::StringLiteral => "StringLiteral",
        EditKind::DocLiteral => "DocLiteral",
        EditKind::ImplWhere => "ImplWhere",
        EditKind::ImplAttr => "ImplAttr",
        EditKind::ImplUnsafe => "ImplUnsafe",
        EditKind::ImplTrait => "ImplTrait",
        EditKind::ImplPolarity => "ImplPolarity",
        EditKind::ImplDefaultness => "ImplDefaultness",
        EditKind::EmptyImplDropped => "EmptyImplDropped",
        EditKind::VisToPubCrate => "VisToPubCrate",
        EditKind::VisToPubInPath => "VisToPubInPath",
        EditKind::VisToPub => "VisToPub",
        EditKind::BodyChanged => "BodyChanged",
        EditKind::ItemDropped => "ItemDropped",
        EditKind::ItemDuplicated => "ItemDuplicated",
        EditKind::MethodBodyChanged => "MethodBodyChanged",
        EditKind::ConstChanged => "ConstChanged",
        EditKind::InlineModAttr => "InlineModAttr",
        EditKind::InlineModMove => "InlineModMove",
        EditKind::FileInnerAttr => "FileInnerAttr",
        EditKind::ExternAbi => "ExternAbi",
        EditKind::ExternAttr => "ExternAttr",
        EditKind::ExternUnsafe => "ExternUnsafe",
        EditKind::EmptyExternDropped => "EmptyExternDropped",
        EditKind::ExternCrateRenamed => "ExternCrateRenamed",
        EditKind::LoneModDecl => "LoneModDecl",
        EditKind::BaseDeclNewFile => "BaseDeclNewFile",
        EditKind::FileDeleted => "FileDeleted",
        EditKind::ModDeclAttr => "ModDeclAttr",
        EditKind::ModVisChanged => "ModVisChanged",
        EditKind::MoveIntoExistingModule => "MoveIntoExistingModule",
        EditKind::InlineModInnerAttr => "InlineModInnerAttr",
        EditKind::PathOnInline => "PathOnInline",
        EditKind::MalformedPath => "MalformedPath",
        EditKind::MacroMod => "MacroMod",
        EditKind::DeclInBlock => "DeclInBlock",
    }
}

struct Case {
    kind: EditKind,
    name: &'static str,
    base: &'static [(&'static str, &'static str)],
    head: &'static [(&'static str, &'static str)],
    files: &'static [&'static str],
    expect_move_only: bool,
    /// Substring that must appear in the joined diff for forbidden edits.
    must_mention: Option<&'static str>,
    /// Exact refusal kind expected for refused constructs (matched on
    /// the typed record, not on the rendered message).
    expect_unsupported: Option<RefusalKind>,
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
        files: &["parent.rs", "child.rs"], expect_move_only: true, must_mention: None, expect_unsupported: None,
    },
    Case {
        kind: EditKind::MoveMethod, name: "move-method-to-child",
        base: &[("parent.rs", "pub struct Engine {\n    pub tick: u64,\n}\n\nimpl Engine {\n    pub fn new() -> Engine {\n        Engine { tick: 0 }\n    }\n\n    fn rest(&self) -> u64 {\n        self.tick\n    }\n}\n")],
        head: &[
            ("parent.rs", "mod child;\n\npub struct Engine {\n    pub tick: u64,\n}\n\nimpl Engine {\n    pub fn new() -> Engine {\n        Engine { tick: 0 }\n    }\n}\n"),
            ("child.rs", "use super::*;\n\nimpl Engine {\n    fn rest(&self) -> u64 {\n        self.tick\n    }\n}\n"),
        ],
        files: &["parent.rs", "child.rs"], expect_move_only: true, must_mention: None, expect_unsupported: None,
    },
    Case {
        kind: EditKind::VisToPubSuper, name: "vis-private-to-pub-super",
        base: &[("parent.rs", "fn secret() -> u32 {\n    7\n}\n")],
        head: &[("parent.rs", "pub(super) fn secret() -> u32 {\n    7\n}\n")],
        files: &["parent.rs"], expect_move_only: true, must_mention: None, expect_unsupported: None,
    },
    Case {
        kind: EditKind::AddUse, name: "add-use-line",
        base: &[("parent.rs", "pub fn f() -> u32 {\n    1\n}\n")],
        head: &[("parent.rs", "use std::collections::HashMap;\n\npub fn f() -> u32 {\n    1\n}\n")],
        files: &["parent.rs"], expect_move_only: true, must_mention: None, expect_unsupported: None,
    },
    Case {
        kind: EditKind::ModDeclNewFile, name: "bare-decl-with-new-file",
        base: &[("parent.rs", "pub fn f() -> u32 {\n    1\n}\n")],
        head: &[
            ("parent.rs", "mod child;\n\npub fn f() -> u32 {\n    1\n}\n"),
            ("child.rs", ""),
        ],
        files: &["parent.rs", "child.rs"], expect_move_only: true, must_mention: None, expect_unsupported: None,
    },
    Case {
        kind: EditKind::AddReexport, name: "add-pub-crate-reexport",
        base: &[("parent.rs", "pub fn c() -> u32 {\n    1\n}\n")],
        head: &[("parent.rs", "pub(crate) use somewhere::x;\n\npub fn c() -> u32 {\n    1\n}\n")],
        files: &["parent.rs"], expect_move_only: true, must_mention: None, expect_unsupported: None,
    },
    Case {
        kind: EditKind::Whitespace, name: "whitespace-only",
        base: &[("parent.rs", "pub fn f() -> u32 {\n    40 + 2\n}\n")],
        head: &[("parent.rs", "pub fn f()->u32{40+2}")],
        files: &["parent.rs"], expect_move_only: true, must_mention: None, expect_unsupported: None,
    },
    Case {
        kind: EditKind::Comment, name: "comment-only",
        base: &[("parent.rs", "pub fn f() -> u32 {\n    1\n}\n")],
        head: &[("parent.rs", "// The answer.\n/* block */\npub fn f() -> u32 {\n    /* inside */ 1 // trailing\n}\n")],
        files: &["parent.rs"], expect_move_only: true, must_mention: None, expect_unsupported: None,
    },
    Case {
        kind: EditKind::StringLiteral, name: "string-literal-body-edit",
        base: &[("parent.rs", "fn message() -> &'static str {\n    \"a  b\"\n}\n")],
        head: &[("parent.rs", "fn message() -> &'static str {\n    \"a b\"\n}\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("message"), expect_unsupported: None,
    },
    Case {
        kind: EditKind::DocLiteral, name: "doc-literal-edit",
        base: &[("parent.rs", "/// The  cache.\npub struct Widget;\n")],
        head: &[("parent.rs", "/// The cache.\npub struct Widget;\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("Widget"), expect_unsupported: None,
    },
    Case {
        kind: EditKind::ImplWhere, name: "impl-where-clause-dropped",
        base: &[("parent.rs", "pub struct Store<T>(pub T);\n\nimpl<T> Store<T> where T: Clone {\n    pub fn get(&self) -> T {\n        self.0.clone()\n    }\n}\n")],
        head: &[("parent.rs", "pub struct Store<T>(pub T);\n\nimpl<T> Store<T> {\n    pub fn get(&self) -> T {\n        self.0.clone()\n    }\n}\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("Store::get"), expect_unsupported: None,
    },
    Case {
        kind: EditKind::ImplAttr, name: "impl-attribute-changed",
        base: &[("parent.rs", "pub struct S;\n\n#[cfg(feature = \"x\")]\nimpl S {\n    pub fn f(&self) {}\n}\n")],
        head: &[("parent.rs", "pub struct S;\n\n#[cfg(feature = \"y\")]\nimpl S {\n    pub fn f(&self) {}\n}\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("S::f"), expect_unsupported: None,
    },
    Case {
        kind: EditKind::ImplUnsafe, name: "impl-unsafe-dropped",
        base: &[("parent.rs", "pub struct S;\n\npub unsafe trait T {\n    fn f(&self);\n}\n\nunsafe impl T for S {\n    fn f(&self) {}\n}\n")],
        head: &[("parent.rs", "pub struct S;\n\npub unsafe trait T {\n    fn f(&self);\n}\n\nimpl T for S {\n    fn f(&self) {}\n}\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("S::f"), expect_unsupported: None,
    },
    Case {
        kind: EditKind::ImplTrait, name: "impl-trait-swapped",
        base: &[("parent.rs", "pub struct S;\n\npub trait A {\n    fn f(&self);\n}\n\npub trait B {\n    fn f(&self);\n}\n\nimpl A for S {\n    fn f(&self) {}\n}\n")],
        head: &[("parent.rs", "pub struct S;\n\npub trait A {\n    fn f(&self);\n}\n\npub trait B {\n    fn f(&self);\n}\n\nimpl B for S {\n    fn f(&self) {}\n}\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("S::f"), expect_unsupported: None,
    },
    Case {
        kind: EditKind::ImplPolarity, name: "impl-negative-polarity-added",
        base: &[("parent.rs", "pub struct S;\n\npub trait Marker {}\n\nimpl Marker for S {}\n")],
        head: &[("parent.rs", "pub struct S;\n\npub trait Marker {}\n\nimpl !Marker for S {}\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("!Marker"), expect_unsupported: None,
    },
    Case {
        kind: EditKind::ImplDefaultness, name: "impl-default-dropped",
        base: &[("parent.rs", "pub struct S;\n\npub trait T {\n    fn f(&self);\n}\n\ndefault impl T for S {\n    fn f(&self) {}\n}\n")],
        head: &[("parent.rs", "pub struct S;\n\npub trait T {\n    fn f(&self);\n}\n\nimpl T for S {\n    fn f(&self) {}\n}\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("S::f"), expect_unsupported: None,
    },
    Case {
        kind: EditKind::EmptyImplDropped, name: "empty-marker-impl-dropped",
        base: &[("parent.rs", "pub struct S;\n\npub trait Marker {}\n\nimpl Marker for S {}\n")],
        head: &[("parent.rs", "pub struct S;\n\npub trait Marker {}\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("Marker"), expect_unsupported: None,
    },
    Case {
        kind: EditKind::VisToPubCrate, name: "vis-private-to-pub-crate",
        base: &[("parent.rs", "fn secret() -> u32 {\n    7\n}\n")],
        head: &[("parent.rs", "pub(crate) fn secret() -> u32 {\n    7\n}\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("secret"), expect_unsupported: None,
    },
    Case {
        kind: EditKind::VisToPubInPath, name: "vis-private-to-pub-in-path",
        base: &[("parent.rs", "fn secret() -> u32 {\n    7\n}\n")],
        head: &[("parent.rs", "pub(in crate::engine) fn secret() -> u32 {\n    7\n}\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("secret"), expect_unsupported: None,
    },
    Case {
        kind: EditKind::VisToPub, name: "vis-private-to-pub",
        base: &[("parent.rs", "fn secret() -> u32 {\n    7\n}\n")],
        head: &[("parent.rs", "pub fn secret() -> u32 {\n    7\n}\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("secret"), expect_unsupported: None,
    },
    Case {
        kind: EditKind::BodyChanged, name: "body-token-changed",
        base: &[("parent.rs", "pub fn compute() -> u32 {\n    40 + 2\n}\n")],
        head: &[("parent.rs", "pub fn compute() -> u32 {\n    40 + 3\n}\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("compute"), expect_unsupported: None,
    },
    Case {
        kind: EditKind::ItemDropped, name: "item-dropped",
        base: &[("parent.rs", "pub fn kept() -> u32 {\n    1\n}\n\npub fn dropped() -> u32 {\n    2\n}\n")],
        head: &[("parent.rs", "pub fn kept() -> u32 {\n    1\n}\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("fn dropped"), expect_unsupported: None,
    },
    Case {
        kind: EditKind::ItemDuplicated, name: "item-duplicated",
        base: &[("parent.rs", "pub fn once() -> u32 {\n    1\n}\n")],
        head: &[("parent.rs", "pub fn once() -> u32 {\n    1\n}\n\npub fn once() -> u32 {\n    1\n}\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("once"), expect_unsupported: None,
    },
    Case {
        kind: EditKind::MethodBodyChanged, name: "method-body-changed",
        base: &[("parent.rs", "pub struct S;\n\nimpl S {\n    pub fn m(&self) -> u32 {\n        1\n    }\n}\n")],
        head: &[("parent.rs", "pub struct S;\n\nimpl S {\n    pub fn m(&self) -> u32 {\n        2\n    }\n}\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("S::m"), expect_unsupported: None,
    },
    Case {
        kind: EditKind::ConstChanged, name: "const-value-changed",
        base: &[("parent.rs", "pub const LIMIT: u32 = 64;\n")],
        head: &[("parent.rs", "pub const LIMIT: u32 = 65;\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("LIMIT"), expect_unsupported: None,
    },
    Case {
        kind: EditKind::InlineModAttr, name: "inline-mod-attr-changed",
        base: &[("parent.rs", "#[cfg(test)]\nmod tests {\n    #[test]\n    fn counts() {\n        assert!(true);\n    }\n}\n")],
        head: &[("parent.rs", "#[cfg(not(test))]\nmod tests {\n    #[test]\n    fn counts() {\n        assert!(true);\n    }\n}\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("tests"), expect_unsupported: None,
    },
    Case {
        kind: EditKind::InlineModMove, name: "item-moved-between-inline-mods",
        base: &[("parent.rs", "mod one {\n    pub fn f() -> u32 {\n        1\n    }\n}\n\nmod two {}\n")],
        head: &[("parent.rs", "mod one {}\n\nmod two {\n    pub fn f() -> u32 {\n        1\n    }\n}\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("fn f"), expect_unsupported: None,
    },
    Case {
        kind: EditKind::FileInnerAttr, name: "file-inner-attr-changed",
        base: &[("parent.rs", "#![cfg(test)]\n\npub fn f() -> u32 {\n    1\n}\n")],
        head: &[("parent.rs", "#![cfg(not(test))]\n\npub fn f() -> u32 {\n    1\n}\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("inner parent.rs"), expect_unsupported: None,
    },
    Case {
        kind: EditKind::ExternAbi, name: "extern-abi-changed",
        base: &[("parent.rs", "unsafe extern \"C\" {\n    fn foreign(input: u32) -> u32;\n}\n")],
        head: &[("parent.rs", "unsafe extern \"system\" {\n    fn foreign(input: u32) -> u32;\n}\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("foreign"), expect_unsupported: None,
    },
    Case {
        kind: EditKind::ExternAttr, name: "extern-attr-changed",
        base: &[("parent.rs", "#[link(name = \"a\")]\nunsafe extern \"C\" {\n    fn foreign(input: u32) -> u32;\n}\n")],
        head: &[("parent.rs", "#[link(name = \"b\")]\nunsafe extern \"C\" {\n    fn foreign(input: u32) -> u32;\n}\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("foreign"), expect_unsupported: None,
    },
    Case {
        kind: EditKind::ExternUnsafe, name: "extern-unsafe-dropped",
        base: &[("parent.rs", "unsafe extern \"C\" {\n    fn foreign(input: u32) -> u32;\n}\n")],
        head: &[("parent.rs", "extern \"C\" {\n    fn foreign(input: u32) -> u32;\n}\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("foreign"), expect_unsupported: None,
    },
    Case {
        kind: EditKind::EmptyExternDropped, name: "empty-extern-block-dropped",
        base: &[("parent.rs", "unsafe extern \"C\" {}\n")],
        head: &[("parent.rs", "")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("extern extern"), expect_unsupported: None,
    },
    Case {
        kind: EditKind::LoneModDecl, name: "decl-without-compared-body",
        base: &[("parent.rs", "pub fn f() -> u32 {\n    1\n}\n")],
        head: &[("parent.rs", "mod child;\n\npub fn f() -> u32 {\n    1\n}\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("child"), expect_unsupported: None,
    },
    Case {
        kind: EditKind::ModDeclAttr, name: "mod-decl-attr-changed",
        base: &[("parent.rs", "mod m;\n"), ("m.rs", "pub fn f() -> u32 {\n    1\n}\n")],
        head: &[("parent.rs", "#[cfg(windows)]\nmod m;\n"), ("m.rs", "pub fn f() -> u32 {\n    1\n}\n")],
        files: &["parent.rs", "m.rs"], expect_move_only: false, must_mention: Some("mod parent_0::m @"), expect_unsupported: None,
    },
    Case {
        kind: EditKind::ModVisChanged, name: "mod-decl-vis-changed",
        base: &[("parent.rs", "mod m;\n"), ("m.rs", "pub fn f() -> u32 {\n    1\n}\n")],
        head: &[("parent.rs", "pub mod m;\n"), ("m.rs", "pub fn f() -> u32 {\n    1\n}\n")],
        files: &["parent.rs", "m.rs"], expect_move_only: false, must_mention: Some("mod parent_0::m @"), expect_unsupported: None,
    },
    Case {
        kind: EditKind::MoveIntoExistingModule, name: "move-into-existing-module",
        base: &[("parent.rs", "mod child;\n\npub fn f() -> u32 {\n    1\n}\n"), ("child.rs", "pub fn g() -> u32 {\n    2\n}\n")],
        head: &[("parent.rs", "mod child;\n"), ("child.rs", "pub fn f() -> u32 {\n    1\n}\n\npub fn g() -> u32 {\n    2\n}\n")],
        files: &["parent.rs", "child.rs"], expect_move_only: false, must_mention: Some("fn f"), expect_unsupported: None,
    },
    Case {
        kind: EditKind::InlineModInnerAttr, name: "inline-mod-inner-attr-same",
        base: &[("parent.rs", "mod m {\n    #![allow(dead_code)]\n    pub fn f() -> u32 {\n        1\n    }\n}\n")],
        head: &[("parent.rs", "mod m {\n    #![allow(dead_code)]\n    pub fn f() -> u32 {\n        1\n    }\n}\n")],
        files: &["parent.rs"], expect_move_only: true, must_mention: None, expect_unsupported: None,
    },
    Case {
        kind: EditKind::InlineModInnerAttr, name: "inline-mod-inner-attr-changed",
        base: &[("parent.rs", "mod m {\n    #![allow(dead_code)]\n    pub fn f() -> u32 {\n        1\n    }\n}\n")],
        head: &[("parent.rs", "mod m {\n    #![allow(unused)]\n    pub fn f() -> u32 {\n        1\n    }\n}\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("mod parent_0::m @"), expect_unsupported: None,
    },
    Case {
        kind: EditKind::PathOnInline, name: "path-on-inline-same",
        base: &[("parent.rs", "#[path = \"thread_files\"]\nmod thread {\n    #[path = \"tls.rs\"]\n    mod local_data;\n}\n")],
        head: &[("parent.rs", "#[path = \"thread_files\"]\nmod thread {\n    #[path = \"tls.rs\"]\n    mod local_data;\n}\n")],
        files: &["parent.rs"], expect_move_only: true, must_mention: None, expect_unsupported: None,
    },
    Case {
        kind: EditKind::MalformedPath, name: "non-string-path-same",
        base: &[("parent.rs", "#[path = 123]\nmod foo;\n")],
        head: &[("parent.rs", "#[path = 123]\nmod foo;\n")],
        files: &["parent.rs"], expect_move_only: true, must_mention: None, expect_unsupported: None,
    },
    Case {
        kind: EditKind::MalformedPath, name: "empty-path-same",
        base: &[("parent.rs", "#[path = \"\"]\nmod foo;\n")],
        head: &[("parent.rs", "#[path = \"\"]\nmod foo;\n")],
        files: &["parent.rs"], expect_move_only: true, must_mention: None, expect_unsupported: None,
    },
    Case {
        kind: EditKind::MalformedPath, name: "duplicate-path-same",
        base: &[("parent.rs", "#[path = \"a.rs\"]\n#[path = \"b.rs\"]\nmod foo;\n")],
        head: &[("parent.rs", "#[path = \"a.rs\"]\n#[path = \"b.rs\"]\nmod foo;\n")],
        files: &["parent.rs"], expect_move_only: true, must_mention: None, expect_unsupported: None,
    },
    Case {
        kind: EditKind::MalformedPath, name: "malformed-path-changed",
        base: &[("parent.rs", "#[path = \"a.rs\"]\n#[path = \"b.rs\"]\nmod foo;\n")],
        head: &[("parent.rs", "#[path = \"a.rs\"]\n#[path = \"c.rs\"]\nmod foo;\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("mod parent_0::foo @"), expect_unsupported: None,
    },
    Case {
        kind: EditKind::MacroMod, name: "macro-mod-same",
        base: &[("parent.rs", "macro_rules! m {\n    () => {\n        mod generated {}\n    };\n}\n")],
        head: &[("parent.rs", "macro_rules! m {\n    () => {\n        mod generated {}\n    };\n}\n")],
        files: &["parent.rs"], expect_move_only: true, must_mention: None, expect_unsupported: None,
    },
    Case {
        kind: EditKind::MacroMod, name: "macro-call-changed",
        base: &[("parent.rs", "macro_rules! m {\n    ($body:expr) => {\n        pub fn f() -> u32 {\n            $body\n        }\n    };\n}\n\nm!(1);\n")],
        head: &[("parent.rs", "macro_rules! m {\n    ($body:expr) => {\n        pub fn f() -> u32 {\n            $body\n        }\n    };\n}\n\nm!(2);\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("m!"), expect_unsupported: None,
    },
    Case {
        kind: EditKind::DeclInBlock, name: "decl-in-block-same",
        base: &[("parent.rs", "pub fn f() {\n    mod hidden;\n}\n")],
        head: &[("parent.rs", "pub fn f() {\n    mod hidden;\n}\n")],
        files: &["parent.rs"], expect_move_only: true, must_mention: None, expect_unsupported: None,
    },
    Case {
        kind: EditKind::DeclInBlock, name: "decl-in-block-changed",
        base: &[("parent.rs", "pub fn f() {\n    mod hidden;\n}\n")],
        head: &[("parent.rs", "pub fn f() {\n    mod shown;\n}\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("fn f"), expect_unsupported: None,
    },
    Case {
        kind: EditKind::FileInnerAttr, name: "one-sided-doc-inner-allowed",
        base: &[("parent.rs", "pub fn f() -> u32 {\n    1\n}\n")],
        head: &[
            ("parent.rs", "mod child;\n\npub fn f() -> u32 {\n    1\n}\n"),
            ("child.rs", "//! Recipe docs.\n"),
        ],
        files: &["parent.rs", "child.rs"], expect_move_only: true, must_mention: None, expect_unsupported: None,
    },
    Case {
        kind: EditKind::ModDeclAttr, name: "attributed-decl-new-file-rejects",
        base: &[("parent.rs", "pub fn f() -> u32 {\n    1\n}\n")],
        head: &[
            ("parent.rs", "#[doc = \"split\"]\nmod child;\n\npub fn f() -> u32 {\n    1\n}\n"),
            ("child.rs", "//! Docs.\n"),
        ],
        files: &["parent.rs", "child.rs"], expect_move_only: false, must_mention: Some("child"), expect_unsupported: None,
    },
    Case {
        kind: EditKind::VisToPubSuper, name: "vis-pub-self-to-pub-super",
        base: &[("parent.rs", "pub(self) fn secret() -> u32 {\n    7\n}\n")],
        head: &[("parent.rs", "pub(super) fn secret() -> u32 {\n    7\n}\n")],
        files: &["parent.rs"], expect_move_only: true, must_mention: None, expect_unsupported: None,
    },
    Case {
        kind: EditKind::ExternCrateRenamed, name: "extern-crate-renamed-target",
        base: &[("parent.rs", "extern crate foo as qux;\n")],
        head: &[("parent.rs", "extern crate bar as qux;\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("qux"), expect_unsupported: None,
    },
    Case {
        kind: EditKind::ItemDropped, name: "drop-qualified-method-mentions-owner",
        base: &[("parent.rs", "pub struct Engine;\n\nimpl crate::Engine {\n    pub fn m(&self) -> u32 {\n        1\n    }\n}\n")],
        head: &[("parent.rs", "pub struct Engine;\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("Engine::m"), expect_unsupported: None,
    },
    Case {
        kind: EditKind::EmptyExternDropped, name: "drop-second-extern-abi",
        base: &[("parent.rs", "extern \"C\" {}\n\nextern \"system\" {}\n")],
        head: &[("parent.rs", "extern \"C\" {}\n")],
        files: &["parent.rs"], expect_move_only: false, must_mention: Some("extern system"), expect_unsupported: None,
    },
    Case {
        kind: EditKind::BaseDeclNewFile, name: "base-decl-head-new-file",
        base: &[("parent.rs", "mod child;\n")],
        head: &[("parent.rs", "mod child;\n"), ("child.rs", "")],
        files: &["parent.rs", "child.rs"], expect_move_only: false, must_mention: Some("child"), expect_unsupported: None,
    },
    Case {
        kind: EditKind::FileDeleted, name: "file-deleted-head-missing",
        base: &[("parent.rs", "pub fn f() -> u32 {\n    1\n}\n"), ("old.rs", "pub fn g() -> u32 {\n    2\n}\n")],
        head: &[("parent.rs", "pub fn f() -> u32 {\n    1\n}\n")],
        files: &["parent.rs", "old.rs"], expect_move_only: false, must_mention: Some("fn g"), expect_unsupported: None,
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
    // The macro keeps the enum and the list in lockstep; the length pin
    // documents the size and the per-kind loop below requires a case.
    assert_eq!(ALL_KINDS.len(), 44, "update ALL_KINDS with the enum");
    let kinds: HashSet<EditKind> = ALL_KINDS.iter().copied().collect();
    assert_eq!(kinds.len(), ALL_KINDS.len(), "duplicate kind in ALL_KINDS");
    let names: HashSet<&str> = ALL_KINDS.iter().map(|kind| edit_kind_name(*kind)).collect();
    assert_eq!(names.len(), ALL_KINDS.len(), "duplicate kind name");
    let covered: HashSet<EditKind> = CASES.iter().map(|case| case.kind).collect();
    for kind in ALL_KINDS {
        assert!(
            covered.contains(kind),
            "edit kind {} has no corpus case",
            edit_kind_name(*kind)
        );
    }
}

#[test]
fn corpus_verdicts_match() {
    for case in CASES {
        let root = stage(case);
        let files: Vec<PathBuf> = case.files.iter().map(PathBuf::from).collect();
        if let Some(kind) = &case.expect_unsupported {
            match moves::verify(&root.join("base"), &root.join("head"), &files) {
                Err(error) => match &error {
                    ArchError::Unsupported {
                        file,
                        line,
                        kind: actual,
                    } => {
                        assert_eq!(
                            actual, kind,
                            "case {}: wrong refusal kind: {error:?}",
                            case.name
                        );
                        assert!(!file.is_empty(), "case {}: empty refusal file", case.name);
                        assert_ne!(*line, 0, "case {}: zero refusal line", case.name);
                    }
                    other => panic!(
                        "case {} ({}): expected Unsupported, got {other:?}",
                        case.name,
                        edit_kind_name(case.kind)
                    ),
                },
                Ok(report) => panic!(
                    "case {} ({}): expected refusal, got verdict: {report:?}",
                    case.name,
                    edit_kind_name(case.kind)
                ),
            }
            continue;
        }
        let report = moves::verify(&root.join("base"), &root.join("head"), &files)
            .unwrap_or_else(|error| panic!("case {}: unexpected error: {error}", case.name));
        assert_eq!(
            report.is_move_only(),
            case.expect_move_only,
            "case {} ({}): unexpected verdict: {report:?}",
            case.name,
            edit_kind_name(case.kind)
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

/// Every `syn::Item` variant. `syn::Item` is `#[non_exhaustive]`, so future
/// variants hit the collector's wildcard arm, which refuses with
/// `Unsupported` (deny by default); that arm cannot be named here by
/// construction.
const ALL_VARIANTS: &[&str] = &[
    "Const",
    "Enum",
    "ExternCrate",
    "Fn",
    "ForeignMod",
    "Impl",
    "Macro",
    "Mod",
    "Static",
    "Struct",
    "Trait",
    "TraitAlias",
    "Type",
    "Union",
    "Use",
    "Verbatim",
];

struct VariantCase {
    variant: &'static str,
    name: &'static str,
    base: &'static [(&'static str, &'static str)],
    head: &'static [(&'static str, &'static str)],
    files: &'static [&'static str],
    expect_move_only: bool,
    /// Proves the head primary source really parses to this variant.
    check: fn(&str) -> bool,
}

fn first_item(src: &str) -> Option<syn::Item> {
    syn::parse_file(src)
        .ok()
        .and_then(|file| file.items.into_iter().next())
}

fn any_item(src: &str, mut matches: impl FnMut(&syn::Item) -> bool) -> bool {
    syn::parse_file(src)
        .map(|file| file.items.iter().any(&mut matches))
        .unwrap_or(false)
}

fn is_variant(name: &str) -> fn(&str) -> bool {
    match name {
        "Fn" => |src| matches!(first_item(src), Some(syn::Item::Fn(_))),
        "Struct" => |src| matches!(first_item(src), Some(syn::Item::Struct(_))),
        "Enum" => |src| matches!(first_item(src), Some(syn::Item::Enum(_))),
        "Union" => |src| matches!(first_item(src), Some(syn::Item::Union(_))),
        "Const" => |src| matches!(first_item(src), Some(syn::Item::Const(_))),
        "Static" => |src| matches!(first_item(src), Some(syn::Item::Static(_))),
        "Type" => |src| matches!(first_item(src), Some(syn::Item::Type(_))),
        "Trait" => |src| matches!(first_item(src), Some(syn::Item::Trait(_))),
        "TraitAlias" => |src| matches!(first_item(src), Some(syn::Item::TraitAlias(_))),
        "Impl" => |src| any_item(src, |item| matches!(item, syn::Item::Impl(_))),
        "ForeignMod" => |src| matches!(first_item(src), Some(syn::Item::ForeignMod(_))),
        "Macro" => |src| matches!(first_item(src), Some(syn::Item::Macro(_))),
        "ExternCrate" => |src| matches!(first_item(src), Some(syn::Item::ExternCrate(_))),
        _ => |_| false,
    }
}

fn is_mod_inline(src: &str) -> bool {
    matches!(
        first_item(src),
        Some(syn::Item::Mod(item)) if item.content.is_some()
    )
}

fn is_mod_decl(src: &str) -> bool {
    matches!(
        first_item(src),
        Some(syn::Item::Mod(item)) if item.content.is_none()
    )
}

fn is_use(src: &str) -> bool {
    matches!(first_item(src), Some(syn::Item::Use(_)))
}

#[rustfmt::skip]
fn variant_cases() -> Vec<VariantCase> {
    vec![
    VariantCase { variant: "Fn", name: "variant-fn",
        base: &[("parent.rs", "pub fn f() -> u32 {\n    1\n}\n")],
        head: &[("parent.rs", "pub fn f() -> u32 {\n    2\n}\n")],
        files: &["parent.rs"], expect_move_only: false, check: is_variant("Fn") },
    VariantCase { variant: "Struct", name: "variant-struct",
        base: &[("parent.rs", "pub struct S {\n    pub a: u32,\n}\n")],
        head: &[("parent.rs", "pub struct S {\n    pub a: u64,\n}\n")],
        files: &["parent.rs"], expect_move_only: false, check: is_variant("Struct") },
    VariantCase { variant: "Enum", name: "variant-enum",
        base: &[("parent.rs", "pub enum E {\n    A,\n    B,\n}\n")],
        head: &[("parent.rs", "pub enum E {\n    A,\n    C,\n}\n")],
        files: &["parent.rs"], expect_move_only: false, check: is_variant("Enum") },
    VariantCase { variant: "Union", name: "variant-union",
        base: &[("parent.rs", "pub union U {\n    pub a: u32,\n}\n")],
        head: &[("parent.rs", "pub union U {\n    pub a: u64,\n}\n")],
        files: &["parent.rs"], expect_move_only: false, check: is_variant("Union") },
    VariantCase { variant: "Const", name: "variant-const",
        base: &[("parent.rs", "pub const C: u32 = 1;\n")],
        head: &[("parent.rs", "pub const C: u32 = 2;\n")],
        files: &["parent.rs"], expect_move_only: false, check: is_variant("Const") },
    VariantCase { variant: "Static", name: "variant-static",
        base: &[("parent.rs", "pub static S: u32 = 1;\n")],
        head: &[("parent.rs", "pub static S: u32 = 2;\n")],
        files: &["parent.rs"], expect_move_only: false, check: is_variant("Static") },
    VariantCase { variant: "Type", name: "variant-type",
        base: &[("parent.rs", "pub type T = u32;\n")],
        head: &[("parent.rs", "pub type T = u64;\n")],
        files: &["parent.rs"], expect_move_only: false, check: is_variant("Type") },
    VariantCase { variant: "Trait", name: "variant-trait",
        base: &[("parent.rs", "pub trait T {\n    fn f(&self);\n}\n")],
        head: &[("parent.rs", "pub trait T {\n    fn g(&self);\n}\n")],
        files: &["parent.rs"], expect_move_only: false, check: is_variant("Trait") },
    VariantCase { variant: "TraitAlias", name: "variant-trait-alias",
        base: &[("parent.rs", "pub trait T = Clone;\n")],
        head: &[("parent.rs", "pub trait T = Clone + Send;\n")],
        files: &["parent.rs"], expect_move_only: false, check: is_variant("TraitAlias") },
    VariantCase { variant: "Impl", name: "variant-impl",
        base: &[("parent.rs", "pub struct S;\n\nimpl S {\n    pub fn m(&self) -> u32 {\n        1\n    }\n}\n")],
        head: &[("parent.rs", "pub struct S;\n\nimpl S {\n    pub fn m(&self) -> u32 {\n        2\n    }\n}\n")],
        files: &["parent.rs"], expect_move_only: false, check: is_variant("Impl") },
    VariantCase { variant: "ForeignMod", name: "variant-foreign-mod",
        base: &[("parent.rs", "unsafe extern \"C\" {\n    fn f() -> u32;\n}\n")],
        head: &[("parent.rs", "unsafe extern \"system\" {\n    fn f() -> u32;\n}\n")],
        files: &["parent.rs"], expect_move_only: false, check: is_variant("ForeignMod") },
    VariantCase { variant: "Macro", name: "variant-macro",
        base: &[("parent.rs", "macro_rules! m {\n    () => {\n        1\n    };\n}\n")],
        head: &[("parent.rs", "macro_rules! m {\n    () => {\n        2\n    };\n}\n")],
        files: &["parent.rs"], expect_move_only: false, check: is_variant("Macro") },
    VariantCase { variant: "ExternCrate", name: "variant-extern-crate",
        base: &[("parent.rs", "extern crate foo;\n")],
        head: &[("parent.rs", "extern crate bar;\n")],
        files: &["parent.rs"], expect_move_only: false, check: is_variant("ExternCrate") },
    VariantCase { variant: "Mod", name: "variant-mod-inline-compared",
        base: &[("parent.rs", "mod m {\n    pub fn f() -> u32 {\n        1\n    }\n}\n")],
        head: &[("parent.rs", "mod m {\n    pub fn f() -> u32 {\n        2\n    }\n}\n")],
        files: &["parent.rs"], expect_move_only: false, check: is_mod_inline },
    VariantCase { variant: "Mod", name: "variant-mod-decl-allowlisted",
        base: &[("parent.rs", "pub fn f() -> u32 {\n    1\n}\n")],
        head: &[("parent.rs", "mod child;\n\npub fn f() -> u32 {\n    1\n}\n"), ("child.rs", "")],
        files: &["parent.rs", "child.rs"], expect_move_only: true, check: is_mod_decl },
    VariantCase { variant: "Use", name: "variant-use-allowlisted",
        base: &[("parent.rs", "pub fn f() -> u32 {\n    1\n}\n")],
        head: &[("parent.rs", "use std::vec::Vec;\n\npub fn f() -> u32 {\n    1\n}\n")],
        files: &["parent.rs"], expect_move_only: true, check: is_use },
    ]
}

#[test]
fn item_variants_have_explicit_disposition() {
    // `Verbatim` never arises from `parse_file`; its three collector arms
    // are unit-tested inside `moves.rs`. Every other variant proves its
    // disposition here: compared (a mutation rejects) or allowlisted.
    assert_eq!(ALL_VARIANTS.len(), 16, "update ALL_VARIANTS with syn");
    let mut covered: HashSet<&str> = variant_cases().iter().map(|row| row.variant).collect();
    covered.insert("Verbatim");
    for variant in ALL_VARIANTS {
        assert!(
            covered.contains(variant),
            "syn::Item variant {variant} has no disposition proof"
        );
    }
    for row in variant_cases() {
        let primary = row.head[0].1;
        assert!(
            (row.check)(primary),
            "row {} does not parse as {}",
            row.name,
            row.variant
        );
        let id = COUNTER.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!(
            "archcheck-variant-{}-{}-{}",
            row.name,
            std::process::id(),
            id
        ));
        for (side, files) in [("base", row.base), ("head", row.head)] {
            let dir = root.join(side);
            std::fs::create_dir_all(&dir).unwrap();
            for (name, content) in files {
                std::fs::write(dir.join(name), content).unwrap();
            }
        }
        let files: Vec<PathBuf> = row.files.iter().map(PathBuf::from).collect();
        let report = moves::verify(&root.join("base"), &root.join("head"), &files)
            .unwrap_or_else(|error| panic!("row {}: unexpected error: {error}", row.name));
        assert_eq!(
            report.is_move_only(),
            row.expect_move_only,
            "row {} ({}): unexpected verdict: {report:?}",
            row.name,
            row.variant
        );
    }
}
