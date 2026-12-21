//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture corpus: one case per allowed difference, per violation kind,
//! and per review case of the movecheck contract.
//!
//! Each case stages a base and head file set from string literals (never
//! `.rs` files, so the crate's own fixtures cannot be mistaken for
//! sources) and pins the exact verdict: move-only with the exact allowed
//! multiset, the exact violation multiset, or the exact refusal.
//! [`ALL_KINDS`] enumerates every [`EditKind`]; `corpus_covers_every_edit_kind`
//! pins that the corpus covers each one, so a new variant without a case
//! fails the suite.

use std::collections::HashSet;

use p11scope_movecheck::moves::{self, AllowedKind, FileContent, VerifyOptions, ViolationKind};
use p11scope_movecheck::resolve::{
    GraphInput, ModuleGraph, build_graph, compare_module_loads, parse_dep_info,
};
use std::path::{Path, PathBuf};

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
    // Allowed edits: `verify_files` must report move-only.
    MoveFn,
    MoveMethod,
    MoveStructFieldVis,
    VisItemToSuper,
    VisSuperToPubIn,
    VisExternFnToSuper,
    HelperSuperImport,
    HelperNamedImport,
    TestsOut,
    TestsOutPathForm,
    RecipePathForm,
    TestsRootPathForm,
    ModRsChild,
    Whitespace,
    CommentKept,
    DedentBlockComment,
    DocLiteralKept,
    EmptyImplMoved,
    NewImplHeader,
    MacroCallMoved,
    GenericsKept,
    NestedInlineMove,
    TwoImplsSameMethod,
    TraitVsInherent,
    AssocConstType,
    NegLiteral,
    RawString,
    R16IncludeMoves,
    UseInTestsOut,
    ExternBlockMove,
    TraitMembersMove,
    StaticConstTypeMove,
    CfgAttrKept,
    IncludedIdentMoves,
    PinnedStays,
    CommentInStringKept,
    RootUseStays,
    MacroDefTestsOut,
    PinnedTestsOut,
    MiscKindsMove,
    MacroBodyPunct,
    InnerSpdxHeaders,
    DeletedFile,
    AddedFile,
    HeaderSpdxLine1Differs,
    DeclRetargeted,
    DeclNameCollidesWithFn,
    InlineNameCollidesWithFn,
    DoubleTestsOut,
    TestsOutWrongModule,
    TestsOutEnvelopeChanged,
    MacroDefEnvelopeSameFile,
    MatchedTwinNotReused,
    TwinPrefersSameFile,
    NewImplHeaderUnknown,
    UseMovedToChild,
    ChildGlobUse,
    ChildPubFacade,
    RootOtherGroupUse,
    RootPubNamedImport,
    RootPubSuperImport,
    ReexportUnknownChild,
    ReexportWrongChild,
    MissedDeclWithSibling,
    PreexistingDeclForNewFile,
    CratesSrcFileUsesPlainDecl,
    CratesTestsRootUsesPath,
    IdenticalFnsAcrossFiles,
    RootLine0NotSpdx,
    RootLine1NotSpdx,
    DuplicateDecls,
    DeclGainsPathAttr,
    DroppedItemInInlineMod,
    AssocMacroMoves,
    TraitMacroMoves,
    ExternStaticsMove,
    EnumUnionFieldVisAllowed,
    UnionFieldVisForbidden,
    EmptyExternDropped,
    ChangedEnumBody,
    ChangedUnionBody,
    NestedDeclUnchanged,
    NestedInlineEmpty,
    IncludeR16WithUnrelatedManifest,
    VisSuperToPubInNested,
    VisMethodToSuper,
    VisSuperToPubInInlineMod,
    VisSuperToPubInNestedDecl,
    AbsoluteIncludeMoves,
    MacroOrderDifferentNames,
    DoubleInlineSameName,
    ForwardMultilinePathDecl,
    TestsOutKeepsMovedUse,
    FmtReflowTestsOut,
    FmtReflowMatchArms,
    FmtReflowMultilineString,
    FmtReflowMethod,
    PathSiblingModRs,
    PathNestedFlat,
    PathNestedDepth2,
    PathNestedModRs,
    PathNestedTestsRoot,
    PathLoaderTolerated,
    PathNestedShadowed,
    // Forbidden edits: `verify_files` must report violations.
    ChangedBody,
    ChangedString,
    ChangedDoc,
    ChangedWhere,
    ChangedGenerics,
    ChangedImplAttr,
    ChangedMethodBody,
    FmtReflowNegativeTwin,
    ShrSpaced,
    ItemDropped,
    ItemDuplicated,
    AddedUse,
    RemovedUse,
    EditedUse,
    PubUseElsewhere,
    NonFacadeChildUse,
    ChildUseWithAttr,
    EnvelopeSameFile,
    EnvelopeOtherFile,
    ModAttrChanged,
    CfgAddedToModLine,
    LoneModDecl,
    DeclNamesExisting,
    DeclGainsPub,
    OrphanChild,
    RecipeDeclWithAttr,
    RecipeDeclPub,
    MacroMoved,
    MacroDefEdited,
    PinnedModulePath,
    PinnedInclude,
    PinnedIncludeStr,
    PinnedDoctest,
    VisToPub,
    VisToPubCrate,
    VisNestedPrivateToSuper,
    VisNestedMethodPrivateToSuper,
    VisNestedFieldPrivateToSuper,
    VisNestedUnionFieldPrivateToSuper,
    VisNestedTupleFieldPrivateToSuper,
    VisNestedDepth2PrivateToSuper,
    VisTestsOutPrivateToSuper,
    VisTestsOutMemberPrivateToSuper,
    VisPathNestedStripDepth1Exact,
    VisPathNestedStripDepth2Exact,
    VisPathNestedStripDepth1Residual,
    VisPathNestedStripDepth2Residual,
    VisPathNestedStripSameChain,
    VisPathNestedStripTopLevelNarrows,
    VisPathNestedStripImplMemberOutside,
    VisPathNestedStripExternOutside,
    VisPathNestedStripFieldOutside,
    VisToPubInPath,
    VisChangedSameFile,
    VisTwoPubInPaths,
    VisFieldToPub,
    HeaderMissing,
    HeaderWrongRoot,
    HeaderSpdxMismatch,
    HeaderExtraInner,
    HeaderMisplaced,
    WrongFormPlainInPath,
    WrongFormPathInPlain,
    WrongFormPlainInTests,
    WrongFormPlainInRoot,
    WrongFormStem,
    CommentDroppedSafety,
    CommentBlockEdited,
    CommentGained,
    EmptyImplDropped,
    TraitBoundChanged,
    ExternAbiChanged,
    DeclInsideInlineModule,
    NestedDeclNew,
    IncludeManifestBypass,
    IncludeMixedR16AndRelative,
    IncludeBareManifestConcat,
    VisPubInWrongPath,
    VisPubInNarrower,
    VisPubInTestsRoot,
    CommentAfterRawHashes,
    NestedTestChildExplicitPath,
    DeclPathWithDotDot,
    HelperUseUnrelatedFile,
    DuplicateChildFacade,
    DuplicateRootReexport,
    HelperNameNotNeeded,
    DuplicateHelperSuper,
    CfgAttrDeclRejected,
    HelperTestsOutOnly,
    SuperGroupNewInChild,
    SuperGroupMovesWithTestsOut,
    PinnedFileMacro,
    FileMacroStays,
    R13LineColMoves,
    DocLiteralAttrMoves,
    RefusalNonLiteralDoc,
    FacadeRootPub,
    FacadePrivateForPub,
    FacadeOverWide,
    FacadeArbitraryPubIn,
    FacadeMissingForPub,
    FacadePubExact,
    FacadeCrateExact,
    FacadeNamedExactCover,
    FacadeRenameRejected,
    FacadePinExact,
    RefusalFacadeMixedPins,
    FacadeNamedMismatch,
    MacroCallEnvelopeChanged,
    FacadeNarrowCrate,
    FacadeNamedPinExact,
    FacadeNestedInnerNamed,
    FacadeNestedInnerGlob,
    FacadeNestedWrongRootNamed,
    FacadeNestedWrongRootGlob,
    FacadeNestedWrongInlineNamed,
    FacadeNestedWrongInlineGlob,
    FacadePlainWrongInlineNamed,
    FacadePlainWrongInlineGlob,
    RefusalSuperInMoved,
    RefusalSuperSuperNested,
    SuperTestsOutUnaffected,
    RefusalPathAnywhere,
    RefusalPathAbsolute,
    RefusalMacroInBody,
    RefusalMacroInNestedBlock,
    RefusalMacroInMacro,
    PinnedTildeDoctest,
    TildeDoctestStays,
    DoctestFenceKindChanged,
    RefusalMovedFacadeUse,
    NestedFieldDoctest,
    NestedVariantDoctest,
    NestedUnionDoctest,
    NestedDocsStay,
    MacroDocsEdited,
    InnerAttrsChanged,
    EncodedSuperSerde,
    EncodedCrateRaw,
    EncodedSelfBody,
    PlainStringMoves,
    EncodedTestsOut,
    PlainDocMoves,
    RefusalImplSuperSelf,
    RefusalImplSuperTrait,
    RefusalImplWhereSuper,
    RefusalImplEncodedAttr,
    ImplPlainMoves,
    PinnedImplDoctest,
    ImplDoctestStays,
    RefusalTraitSuperBound,
    EncodedSpacedPath,
    PlainSpacedString,
    RefusalExternEncodedAttr,
    PathSiblingFooRsMiss,
    PathNestedMiss,
    PathNestedPub,
    PathNestedTestsOutShape,
    PathNestedConfusable,
    PathLoadedNestedDecoy,
    NestedWorkspaceTestRoot,
    InlinePathLoadsChild,
    NestedUnoccupiedDir,
    PathNaturalNested,
    PathPlantedChange,
    PathNestedChildUse,
    PathSameNameTwoScopes,
    PathNestedWrongInline,
    // Refused constructs and errors.
    RefusalInlineInnerAttr,
    RefusalMalformedPath,
    RefusalEmptyPath,
    RefusalDupPath,
    ErrorParse,
    ErrorEmpty,
    RefusalMacroShadowMove,
    RefusalMacroShadowReorder,
    RefusalMacroDefInSplit,
    RefusalMacroDefStaysInRoot,
    RefusalVisPubInUnprovable,
    RefusalMacroDefSwap,
    RefusalNestedSuper,
    RefusalPathEscape,
    RefusalPathEscapeStays,
    RefusalMalformedStays,
    RefusalDupStays,
    RefusalEmptyStays,
    RefusalPathOnInline,
    RefusalPathOnItem,
    RefusalPathInMacro,
    RefusalPlainAmbiguous,
    RefusalPlainInBlock,
    RefusalCyclicModules,
    RefusalDualProvenance,
    NestedOutsideModule,
    NestedNeedsReimport,
    NestedInherentMember,
    NestedExternMember,
    NestedCarriedUse,
    NestedTraitNoImport,
    NestedReimportHealthy,
    NestedPubNamedImport,
    NestedTraitGlob,
    NestedEmptyImplRides,
    NestedPubInImport,
}

/// Display name per kind. Deliberately exhaustive with no wildcard: adding
/// an [`EditKind`] row breaks compilation here until the arm is added.
fn edit_kind_name(kind: EditKind) -> &'static str {
    match kind {
        EditKind::MoveFn => "MoveFn",
        EditKind::MoveMethod => "MoveMethod",
        EditKind::MoveStructFieldVis => "MoveStructFieldVis",
        EditKind::VisItemToSuper => "VisItemToSuper",
        EditKind::VisSuperToPubIn => "VisSuperToPubIn",
        EditKind::VisExternFnToSuper => "VisExternFnToSuper",
        EditKind::FacadeRootPub => "FacadeRootPub",
        EditKind::HelperSuperImport => "HelperSuperImport",
        EditKind::HelperNamedImport => "HelperNamedImport",
        EditKind::TestsOut => "TestsOut",
        EditKind::TestsOutPathForm => "TestsOutPathForm",
        EditKind::RecipePathForm => "RecipePathForm",
        EditKind::TestsRootPathForm => "TestsRootPathForm",
        EditKind::ModRsChild => "ModRsChild",
        EditKind::Whitespace => "Whitespace",
        EditKind::CommentKept => "CommentKept",
        EditKind::DedentBlockComment => "DedentBlockComment",
        EditKind::DocLiteralKept => "DocLiteralKept",
        EditKind::EmptyImplMoved => "EmptyImplMoved",
        EditKind::NewImplHeader => "NewImplHeader",
        EditKind::MacroCallMoved => "MacroCallMoved",
        EditKind::GenericsKept => "GenericsKept",
        EditKind::NestedInlineMove => "NestedInlineMove",
        EditKind::TwoImplsSameMethod => "TwoImplsSameMethod",
        EditKind::TraitVsInherent => "TraitVsInherent",
        EditKind::AssocConstType => "AssocConstType",
        EditKind::NegLiteral => "NegLiteral",
        EditKind::RawString => "RawString",
        EditKind::R16IncludeMoves => "R16IncludeMoves",
        EditKind::UseInTestsOut => "UseInTestsOut",
        EditKind::ExternBlockMove => "ExternBlockMove",
        EditKind::TraitMembersMove => "TraitMembersMove",
        EditKind::StaticConstTypeMove => "StaticConstTypeMove",
        EditKind::CfgAttrKept => "CfgAttrKept",
        EditKind::IncludedIdentMoves => "IncludedIdentMoves",
        EditKind::PinnedStays => "PinnedStays",
        EditKind::CommentInStringKept => "CommentInStringKept",
        EditKind::RootUseStays => "RootUseStays",
        EditKind::MacroDefTestsOut => "MacroDefTestsOut",
        EditKind::PinnedTestsOut => "PinnedTestsOut",
        EditKind::MiscKindsMove => "MiscKindsMove",
        EditKind::MacroBodyPunct => "MacroBodyPunct",
        EditKind::InnerSpdxHeaders => "InnerSpdxHeaders",
        EditKind::DeletedFile => "DeletedFile",
        EditKind::AddedFile => "AddedFile",
        EditKind::HeaderSpdxLine1Differs => "HeaderSpdxLine1Differs",
        EditKind::DeclRetargeted => "DeclRetargeted",
        EditKind::DeclNameCollidesWithFn => "DeclNameCollidesWithFn",
        EditKind::InlineNameCollidesWithFn => "InlineNameCollidesWithFn",
        EditKind::DoubleTestsOut => "DoubleTestsOut",
        EditKind::TestsOutWrongModule => "TestsOutWrongModule",
        EditKind::TestsOutEnvelopeChanged => "TestsOutEnvelopeChanged",
        EditKind::MacroDefEnvelopeSameFile => "MacroDefEnvelopeSameFile",
        EditKind::MatchedTwinNotReused => "MatchedTwinNotReused",
        EditKind::TwinPrefersSameFile => "TwinPrefersSameFile",
        EditKind::NewImplHeaderUnknown => "NewImplHeaderUnknown",
        EditKind::UseMovedToChild => "UseMovedToChild",
        EditKind::ChildGlobUse => "ChildGlobUse",
        EditKind::ChildPubFacade => "ChildPubFacade",
        EditKind::RootOtherGroupUse => "RootOtherGroupUse",
        EditKind::RootPubNamedImport => "RootPubNamedImport",
        EditKind::RootPubSuperImport => "RootPubSuperImport",
        EditKind::ReexportUnknownChild => "ReexportUnknownChild",
        EditKind::ReexportWrongChild => "ReexportWrongChild",
        EditKind::MissedDeclWithSibling => "MissedDeclWithSibling",
        EditKind::PreexistingDeclForNewFile => "PreexistingDeclForNewFile",
        EditKind::CratesSrcFileUsesPlainDecl => "CratesSrcFileUsesPlainDecl",
        EditKind::CratesTestsRootUsesPath => "CratesTestsRootUsesPath",
        EditKind::IdenticalFnsAcrossFiles => "IdenticalFnsAcrossFiles",
        EditKind::RootLine0NotSpdx => "RootLine0NotSpdx",
        EditKind::RootLine1NotSpdx => "RootLine1NotSpdx",
        EditKind::DuplicateDecls => "DuplicateDecls",
        EditKind::DeclGainsPathAttr => "DeclGainsPathAttr",
        EditKind::DroppedItemInInlineMod => "DroppedItemInInlineMod",
        EditKind::AssocMacroMoves => "AssocMacroMoves",
        EditKind::TraitMacroMoves => "TraitMacroMoves",
        EditKind::ExternStaticsMove => "ExternStaticsMove",
        EditKind::EnumUnionFieldVisAllowed => "EnumUnionFieldVisAllowed",
        EditKind::UnionFieldVisForbidden => "UnionFieldVisForbidden",
        EditKind::EmptyExternDropped => "EmptyExternDropped",
        EditKind::ChangedEnumBody => "ChangedEnumBody",
        EditKind::ChangedUnionBody => "ChangedUnionBody",
        EditKind::NestedDeclUnchanged => "NestedDeclUnchanged",
        EditKind::NestedInlineEmpty => "NestedInlineEmpty",
        EditKind::IncludeR16WithUnrelatedManifest => "IncludeR16WithUnrelatedManifest",
        EditKind::VisSuperToPubInNested => "VisSuperToPubInNested",
        EditKind::VisMethodToSuper => "VisMethodToSuper",
        EditKind::VisSuperToPubInInlineMod => "VisSuperToPubInInlineMod",
        EditKind::VisSuperToPubInNestedDecl => "VisSuperToPubInNestedDecl",
        EditKind::AbsoluteIncludeMoves => "AbsoluteIncludeMoves",
        EditKind::MacroOrderDifferentNames => "MacroOrderDifferentNames",
        EditKind::DoubleInlineSameName => "DoubleInlineSameName",
        EditKind::ForwardMultilinePathDecl => "ForwardMultilinePathDecl",
        EditKind::TestsOutKeepsMovedUse => "TestsOutKeepsMovedUse",
        EditKind::FmtReflowTestsOut => "FmtReflowTestsOut",
        EditKind::FmtReflowMatchArms => "FmtReflowMatchArms",
        EditKind::FmtReflowMultilineString => "FmtReflowMultilineString",
        EditKind::FmtReflowMethod => "FmtReflowMethod",
        EditKind::PathSiblingModRs => "PathSiblingModRs",
        EditKind::PathNestedFlat => "PathNestedFlat",
        EditKind::PathNestedDepth2 => "PathNestedDepth2",
        EditKind::PathNestedModRs => "PathNestedModRs",
        EditKind::PathNestedTestsRoot => "PathNestedTestsRoot",
        EditKind::PathLoaderTolerated => "PathLoaderTolerated",
        EditKind::PathNestedShadowed => "PathNestedShadowed",
        EditKind::ChangedBody => "ChangedBody",
        EditKind::ChangedString => "ChangedString",
        EditKind::ChangedDoc => "ChangedDoc",
        EditKind::ChangedWhere => "ChangedWhere",
        EditKind::ChangedGenerics => "ChangedGenerics",
        EditKind::ChangedImplAttr => "ChangedImplAttr",
        EditKind::ChangedMethodBody => "ChangedMethodBody",
        EditKind::FmtReflowNegativeTwin => "FmtReflowNegativeTwin",
        EditKind::ShrSpaced => "ShrSpaced",
        EditKind::ItemDropped => "ItemDropped",
        EditKind::ItemDuplicated => "ItemDuplicated",
        EditKind::AddedUse => "AddedUse",
        EditKind::RemovedUse => "RemovedUse",
        EditKind::EditedUse => "EditedUse",
        EditKind::PubUseElsewhere => "PubUseElsewhere",
        EditKind::NonFacadeChildUse => "NonFacadeChildUse",
        EditKind::ChildUseWithAttr => "ChildUseWithAttr",
        EditKind::EnvelopeSameFile => "EnvelopeSameFile",
        EditKind::EnvelopeOtherFile => "EnvelopeOtherFile",
        EditKind::ModAttrChanged => "ModAttrChanged",
        EditKind::CfgAddedToModLine => "CfgAddedToModLine",
        EditKind::LoneModDecl => "LoneModDecl",
        EditKind::DeclNamesExisting => "DeclNamesExisting",
        EditKind::DeclGainsPub => "DeclGainsPub",
        EditKind::OrphanChild => "OrphanChild",
        EditKind::RecipeDeclWithAttr => "RecipeDeclWithAttr",
        EditKind::RecipeDeclPub => "RecipeDeclPub",
        EditKind::MacroMoved => "MacroMoved",
        EditKind::MacroDefEdited => "MacroDefEdited",
        EditKind::PinnedModulePath => "PinnedModulePath",
        EditKind::PinnedInclude => "PinnedInclude",
        EditKind::PinnedIncludeStr => "PinnedIncludeStr",
        EditKind::PinnedDoctest => "PinnedDoctest",
        EditKind::VisToPub => "VisToPub",
        EditKind::VisToPubCrate => "VisToPubCrate",
        EditKind::VisNestedPrivateToSuper => "VisNestedPrivateToSuper",
        EditKind::VisNestedMethodPrivateToSuper => "VisNestedMethodPrivateToSuper",
        EditKind::VisNestedFieldPrivateToSuper => "VisNestedFieldPrivateToSuper",
        EditKind::VisNestedUnionFieldPrivateToSuper => "VisNestedUnionFieldPrivateToSuper",
        EditKind::VisNestedTupleFieldPrivateToSuper => "VisNestedTupleFieldPrivateToSuper",
        EditKind::VisNestedDepth2PrivateToSuper => "VisNestedDepth2PrivateToSuper",
        EditKind::VisTestsOutPrivateToSuper => "VisTestsOutPrivateToSuper",
        EditKind::VisTestsOutMemberPrivateToSuper => "VisTestsOutMemberPrivateToSuper",
        EditKind::VisPathNestedStripDepth1Exact => "VisPathNestedStripDepth1Exact",
        EditKind::VisPathNestedStripDepth2Exact => "VisPathNestedStripDepth2Exact",
        EditKind::VisPathNestedStripDepth1Residual => "VisPathNestedStripDepth1Residual",
        EditKind::VisPathNestedStripDepth2Residual => "VisPathNestedStripDepth2Residual",
        EditKind::VisPathNestedStripSameChain => "VisPathNestedStripSameChain",
        EditKind::VisPathNestedStripTopLevelNarrows => "VisPathNestedStripTopLevelNarrows",
        EditKind::VisPathNestedStripImplMemberOutside => "VisPathNestedStripImplMemberOutside",
        EditKind::VisPathNestedStripExternOutside => "VisPathNestedStripExternOutside",
        EditKind::VisPathNestedStripFieldOutside => "VisPathNestedStripFieldOutside",
        EditKind::VisToPubInPath => "VisToPubInPath",
        EditKind::VisChangedSameFile => "VisChangedSameFile",
        EditKind::VisTwoPubInPaths => "VisTwoPubInPaths",
        EditKind::VisFieldToPub => "VisFieldToPub",
        EditKind::HeaderMissing => "HeaderMissing",
        EditKind::HeaderWrongRoot => "HeaderWrongRoot",
        EditKind::HeaderSpdxMismatch => "HeaderSpdxMismatch",
        EditKind::HeaderExtraInner => "HeaderExtraInner",
        EditKind::HeaderMisplaced => "HeaderMisplaced",
        EditKind::WrongFormPlainInPath => "WrongFormPlainInPath",
        EditKind::WrongFormPathInPlain => "WrongFormPathInPlain",
        EditKind::WrongFormPlainInTests => "WrongFormPlainInTests",
        EditKind::WrongFormPlainInRoot => "WrongFormPlainInRoot",
        EditKind::WrongFormStem => "WrongFormStem",
        EditKind::CommentDroppedSafety => "CommentDroppedSafety",
        EditKind::CommentBlockEdited => "CommentBlockEdited",
        EditKind::CommentGained => "CommentGained",
        EditKind::EmptyImplDropped => "EmptyImplDropped",
        EditKind::TraitBoundChanged => "TraitBoundChanged",
        EditKind::ExternAbiChanged => "ExternAbiChanged",
        EditKind::DeclInsideInlineModule => "DeclInsideInlineModule",
        EditKind::NestedDeclNew => "NestedDeclNew",
        EditKind::IncludeManifestBypass => "IncludeManifestBypass",
        EditKind::IncludeMixedR16AndRelative => "IncludeMixedR16AndRelative",
        EditKind::IncludeBareManifestConcat => "IncludeBareManifestConcat",
        EditKind::VisPubInWrongPath => "VisPubInWrongPath",
        EditKind::VisPubInNarrower => "VisPubInNarrower",
        EditKind::VisPubInTestsRoot => "VisPubInTestsRoot",
        EditKind::CommentAfterRawHashes => "CommentAfterRawHashes",
        EditKind::NestedTestChildExplicitPath => "NestedTestChildExplicitPath",
        EditKind::DeclPathWithDotDot => "DeclPathWithDotDot",
        EditKind::HelperUseUnrelatedFile => "HelperUseUnrelatedFile",
        EditKind::DuplicateChildFacade => "DuplicateChildFacade",
        EditKind::DuplicateRootReexport => "DuplicateRootReexport",
        EditKind::HelperNameNotNeeded => "HelperNameNotNeeded",
        EditKind::DuplicateHelperSuper => "DuplicateHelperSuper",
        EditKind::CfgAttrDeclRejected => "CfgAttrDeclRejected",
        EditKind::HelperTestsOutOnly => "HelperTestsOutOnly",
        EditKind::SuperGroupNewInChild => "SuperGroupNewInChild",
        EditKind::SuperGroupMovesWithTestsOut => "SuperGroupMovesWithTestsOut",
        EditKind::PinnedFileMacro => "PinnedFileMacro",
        EditKind::FileMacroStays => "FileMacroStays",
        EditKind::R13LineColMoves => "R13LineColMoves",
        EditKind::DocLiteralAttrMoves => "DocLiteralAttrMoves",
        EditKind::RefusalNonLiteralDoc => "RefusalNonLiteralDoc",
        EditKind::FacadePrivateForPub => "FacadePrivateForPub",
        EditKind::FacadeOverWide => "FacadeOverWide",
        EditKind::FacadeArbitraryPubIn => "FacadeArbitraryPubIn",
        EditKind::FacadeMissingForPub => "FacadeMissingForPub",
        EditKind::FacadePubExact => "FacadePubExact",
        EditKind::FacadeCrateExact => "FacadeCrateExact",
        EditKind::FacadeNamedExactCover => "FacadeNamedExactCover",
        EditKind::FacadeRenameRejected => "FacadeRenameRejected",
        EditKind::FacadePinExact => "FacadePinExact",
        EditKind::RefusalFacadeMixedPins => "RefusalFacadeMixedPins",
        EditKind::FacadeNamedMismatch => "FacadeNamedMismatch",
        EditKind::MacroCallEnvelopeChanged => "MacroCallEnvelopeChanged",
        EditKind::FacadeNarrowCrate => "FacadeNarrowCrate",
        EditKind::FacadeNamedPinExact => "FacadeNamedPinExact",
        EditKind::FacadeNestedInnerNamed => "FacadeNestedInnerNamed",
        EditKind::FacadeNestedInnerGlob => "FacadeNestedInnerGlob",
        EditKind::FacadeNestedWrongRootNamed => "FacadeNestedWrongRootNamed",
        EditKind::FacadeNestedWrongRootGlob => "FacadeNestedWrongRootGlob",
        EditKind::FacadeNestedWrongInlineNamed => "FacadeNestedWrongInlineNamed",
        EditKind::FacadeNestedWrongInlineGlob => "FacadeNestedWrongInlineGlob",
        EditKind::FacadePlainWrongInlineNamed => "FacadePlainWrongInlineNamed",
        EditKind::FacadePlainWrongInlineGlob => "FacadePlainWrongInlineGlob",
        EditKind::RefusalSuperInMoved => "RefusalSuperInMoved",
        EditKind::RefusalSuperSuperNested => "RefusalSuperSuperNested",
        EditKind::SuperTestsOutUnaffected => "SuperTestsOutUnaffected",
        EditKind::RefusalPathAnywhere => "RefusalPathAnywhere",
        EditKind::RefusalPathAbsolute => "RefusalPathAbsolute",
        EditKind::RefusalMacroInBody => "RefusalMacroInBody",
        EditKind::RefusalMacroInNestedBlock => "RefusalMacroInNestedBlock",
        EditKind::RefusalMacroInMacro => "RefusalMacroInMacro",
        EditKind::PinnedTildeDoctest => "PinnedTildeDoctest",
        EditKind::TildeDoctestStays => "TildeDoctestStays",
        EditKind::DoctestFenceKindChanged => "DoctestFenceKindChanged",
        EditKind::RefusalMovedFacadeUse => "RefusalMovedFacadeUse",
        EditKind::NestedFieldDoctest => "NestedFieldDoctest",
        EditKind::NestedVariantDoctest => "NestedVariantDoctest",
        EditKind::NestedUnionDoctest => "NestedUnionDoctest",
        EditKind::NestedDocsStay => "NestedDocsStay",
        EditKind::MacroDocsEdited => "MacroDocsEdited",
        EditKind::InnerAttrsChanged => "InnerAttrsChanged",
        EditKind::EncodedSuperSerde => "EncodedSuperSerde",
        EditKind::EncodedCrateRaw => "EncodedCrateRaw",
        EditKind::EncodedSelfBody => "EncodedSelfBody",
        EditKind::PlainStringMoves => "PlainStringMoves",
        EditKind::EncodedTestsOut => "EncodedTestsOut",
        EditKind::PlainDocMoves => "PlainDocMoves",
        EditKind::RefusalImplSuperSelf => "RefusalImplSuperSelf",
        EditKind::RefusalImplSuperTrait => "RefusalImplSuperTrait",
        EditKind::RefusalImplWhereSuper => "RefusalImplWhereSuper",
        EditKind::RefusalImplEncodedAttr => "RefusalImplEncodedAttr",
        EditKind::ImplPlainMoves => "ImplPlainMoves",
        EditKind::PinnedImplDoctest => "PinnedImplDoctest",
        EditKind::ImplDoctestStays => "ImplDoctestStays",
        EditKind::RefusalTraitSuperBound => "RefusalTraitSuperBound",
        EditKind::EncodedSpacedPath => "EncodedSpacedPath",
        EditKind::PlainSpacedString => "PlainSpacedString",
        EditKind::RefusalExternEncodedAttr => "RefusalExternEncodedAttr",
        EditKind::PathSiblingFooRsMiss => "PathSiblingFooRsMiss",
        EditKind::PathNestedMiss => "PathNestedMiss",
        EditKind::PathNestedPub => "PathNestedPub",
        EditKind::PathNestedTestsOutShape => "PathNestedTestsOutShape",
        EditKind::PathNestedConfusable => "PathNestedConfusable",
        EditKind::PathLoadedNestedDecoy => "PathLoadedNestedDecoy",
        EditKind::NestedWorkspaceTestRoot => "NestedWorkspaceTestRoot",
        EditKind::InlinePathLoadsChild => "InlinePathLoadsChild",
        EditKind::NestedUnoccupiedDir => "NestedUnoccupiedDir",
        EditKind::PathNaturalNested => "PathNaturalNested",
        EditKind::PathPlantedChange => "PathPlantedChange",
        EditKind::PathNestedChildUse => "PathNestedChildUse",
        EditKind::PathSameNameTwoScopes => "PathSameNameTwoScopes",
        EditKind::PathNestedWrongInline => "PathNestedWrongInline",
        EditKind::RefusalInlineInnerAttr => "RefusalInlineInnerAttr",
        EditKind::RefusalMalformedPath => "RefusalMalformedPath",
        EditKind::RefusalEmptyPath => "RefusalEmptyPath",
        EditKind::RefusalDupPath => "RefusalDupPath",
        EditKind::ErrorParse => "ErrorParse",
        EditKind::ErrorEmpty => "ErrorEmpty",
        EditKind::RefusalMacroShadowMove => "RefusalMacroShadowMove",
        EditKind::RefusalMacroShadowReorder => "RefusalMacroShadowReorder",
        EditKind::RefusalMacroDefInSplit => "RefusalMacroDefInSplit",
        EditKind::RefusalMacroDefStaysInRoot => "RefusalMacroDefStaysInRoot",
        EditKind::RefusalVisPubInUnprovable => "RefusalVisPubInUnprovable",
        EditKind::RefusalMacroDefSwap => "RefusalMacroDefSwap",
        EditKind::RefusalNestedSuper => "RefusalNestedSuper",
        EditKind::RefusalPathEscape => "RefusalPathEscape",
        EditKind::RefusalPathEscapeStays => "RefusalPathEscapeStays",
        EditKind::RefusalMalformedStays => "RefusalMalformedStays",
        EditKind::RefusalDupStays => "RefusalDupStays",
        EditKind::RefusalEmptyStays => "RefusalEmptyStays",
        EditKind::RefusalPathOnInline => "RefusalPathOnInline",
        EditKind::RefusalPathOnItem => "RefusalPathOnItem",
        EditKind::RefusalPathInMacro => "RefusalPathInMacro",
        EditKind::RefusalPlainAmbiguous => "RefusalPlainAmbiguous",
        EditKind::RefusalPlainInBlock => "RefusalPlainInBlock",
        EditKind::RefusalCyclicModules => "RefusalCyclicModules",
        EditKind::RefusalDualProvenance => "RefusalDualProvenance",
        EditKind::NestedOutsideModule => "NestedOutsideModule",
        EditKind::NestedNeedsReimport => "NestedNeedsReimport",
        EditKind::NestedInherentMember => "NestedInherentMember",
        EditKind::NestedExternMember => "NestedExternMember",
        EditKind::NestedCarriedUse => "NestedCarriedUse",
        EditKind::NestedTraitNoImport => "NestedTraitNoImport",
        EditKind::NestedReimportHealthy => "NestedReimportHealthy",
        EditKind::NestedPubNamedImport => "NestedPubNamedImport",
        EditKind::NestedTraitGlob => "NestedTraitGlob",
        EditKind::NestedEmptyImplRides => "NestedEmptyImplRides",
        EditKind::NestedPubInImport => "NestedPubInImport",
    }
}

/// The expected verdict of a case.
enum Expect {
    /// Move-only with no violations.
    MoveOnly,
    /// Exactly these violation kinds (as a multiset).
    Violations(&'static [ViolationKind]),
    /// A refusal whose display mentions the needle.
    Refusal(&'static str),
    /// A parse or usage error whose display mentions the needle.
    Error(&'static str),
}

struct Case {
    kind: EditKind,
    name: &'static str,
    base: &'static [(&'static str, &'static str)],
    head: &'static [(&'static str, &'static str)],
    path_loaded: &'static [&'static str],
    expect: Expect,
    /// Exactly these allowed kinds (as a multiset).
    allowed: &'static [AllowedKind],
    /// Substring that must appear in the joined violations for forbidden edits.
    must_mention: Option<&'static str>,
}

#[rustfmt::skip]
const CASES: &[Case] = &[
    Case {
        kind: EditKind::MoveFn, name: "move-fn-to-child",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

use self::child::*;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
use super::*;

fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Facade, AllowedKind::Facade],
        must_mention: None,
    },
    // A plain crate root needs `#[path]` for its split child: a
    // plain declaration would resolve beside the root, so only a
    // `#[path]` value bridges the policy child directory (savant 2).
    Case {
        kind: EditKind::MoveFn, name: "plain-crate-root-split-needs-path",
        base: &[("src/lib.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/lib.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "lib/child.rs"]
mod child;

use self::child::*;

pub fn top() -> u32 {
    2
}
"#),
            ("src/lib/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/lib.rs
use super::*;

fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Facade, AllowedKind::Facade],
        must_mention: None,
    },
    Case {
        kind: EditKind::MoveMethod, name: "move-method-to-child",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub struct Engine {
    pub tick: u64,
}

impl Engine {
    pub fn new() -> Engine {
        Engine { tick: 0 }
    }

    fn rest(&self) -> u64 {
        self.tick
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

use self::child::*;

pub struct Engine {
    pub tick: u64,
}

impl Engine {
    pub fn new() -> Engine {
        Engine { tick: 0 }
    }
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
use super::*;

impl Engine {
    fn rest(&self) -> u64 {
        self.tick
    }
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Facade, AllowedKind::Facade],
        must_mention: None,
    },
    Case {
        kind: EditKind::MoveStructFieldVis, name: "struct-field-private-to-pub-super",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub struct Point {
    x: u32,
    pub y: u32,
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub use self::child::*;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
use super::*;

pub struct Point {
    pub(super) x: u32,
    pub y: u32,
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Facade, AllowedKind::Facade, AllowedKind::Visibility],
        must_mention: None,
    },
    Case {
        kind: EditKind::VisItemToSuper, name: "vis-private-to-pub-super",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn secret() -> u32 {
    7
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub(super) fn secret() -> u32 {
    7
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Visibility],
        must_mention: None,
    },
    Case {
        kind: EditKind::VisNestedPrivateToSuper, name: "vis-nested-private-to-pub-super-is-widening",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn top() -> u32 {
    2
}

mod inner {
    fn secret() -> u32 {
        7
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs

mod inner {
    pub(super) fn secret() -> u32 {
        7
    }
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::VisibilityWidened]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("secret"),
    },
    Case {
        kind: EditKind::VisNestedMethodPrivateToSuper, name: "vis-nested-method-private-to-pub-super-is-widening",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn top() -> u32 {
    2
}

mod inner {
    pub struct Engine {
        tick: u64,
    }

    impl Engine {
        fn rest(&self) -> u64 {
            self.tick
        }
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs

mod inner {
    pub struct Engine {
        tick: u64,
    }

    impl Engine {
        pub(super) fn rest(&self) -> u64 {
            self.tick
        }
    }
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::VisibilityWidened]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("rest"),
    },
    Case {
        kind: EditKind::VisNestedFieldPrivateToSuper, name: "vis-nested-field-private-to-pub-super-is-widening",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn top() -> u32 {
    2
}

mod inner {
    pub struct Bundle {
        hits: u64,
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs

mod inner {
    pub struct Bundle {
        pub(super) hits: u64,
    }
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::VisibilityWidened]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("Bundle"),
    },
    // Nested union-field twin of the struct-field case above: field
    // visibility on union fields is legal Rust (unlike enum variant
    // fields, which are a typed refusal, not an R7 site), so the
    // private-to-`pub(super)` transition under an inline module is a
    // genuine widening. The `pub` owner keeps the member widening
    // externally observable instead of masked by a private owner.
    Case {
        kind: EditKind::VisNestedUnionFieldPrivateToSuper, name: "vis-nested-union-field-private-to-pub-super-is-widening",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn top() -> u32 {
    2
}

mod inner {
    pub union Cache {
        hits: u64,
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs

mod inner {
    pub union Cache {
        pub(super) hits: u64,
    }
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::VisibilityWidened]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("Cache"),
    },
    Case {
        kind: EditKind::VisTestsOutPrivateToSuper, name: "vis-tests-out-private-to-pub-super-is-widening",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn top() -> u32 {
    2
}

#[cfg(test)]
mod tests {
    fn helper() -> u32 {
        7
    }

    #[test]
    fn counts() {
        assert_eq!(helper(), 7);
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn top() -> u32 {
    2
}

#[cfg(test)]
mod tests;
"#),
            ("src/parent/tests.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub(super) fn helper() -> u32 {
    7
}

#[test]
fn counts() {
    assert_eq!(helper(), 7);
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::VisibilityWidened]),
        allowed: &[AllowedKind::TestsOut, AllowedKind::NewFileHeader],
        must_mention: Some("helper"),
    },
    // Tuple-struct twin of the nested named-field case: positional
    // fields flow through the same `field_vis` zip, so the first
    // field's private-to-`pub(super)` under an inline module widens
    // exactly like a named field.
    Case {
        kind: EditKind::VisNestedTupleFieldPrivateToSuper, name: "vis-nested-tuple-field-private-to-pub-super-is-widening",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn top() -> u32 {
    2
}

mod inner {
    pub struct Pair(u64, u64);
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs

mod inner {
    pub struct Pair(pub(super) u64, u64);
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::VisibilityWidened]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("Pair"),
    },
    // Depth-2 twin of the nested free-item case: two inline modules
    // stand between the item and the file body, so `pub(super)` in
    // the child names a scope outside both.
    Case {
        kind: EditKind::VisNestedDepth2PrivateToSuper, name: "vis-nested-depth2-private-to-pub-super-is-widening",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn top() -> u32 {
    2
}

mod outer {
    mod inner {
        fn secret() -> u32 {
            7
        }
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs

mod outer {
    mod inner {
        pub(super) fn secret() -> u32 {
            7
        }
    }
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::VisibilityWidened]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("secret"),
    },
    // Exact nested-declaration twin of `path-nested-flat-child`: the
    // item leaves `mod m` through the `#[path]` child, so base
    // `crate::parent::m` is exactly what head `pub(super)` denotes
    // from `crate::parent::m::child`. The declaration chain strips;
    // no residual inline module survives.
    Case {
        kind: EditKind::VisPathNestedStripDepth1Exact, name: "vis-path-nested-strip-depth1-exact",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    fn helper() -> u32 {
        1
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    #[path = "../child.rs"]
    mod child;
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub(super) fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Visibility],
        must_mention: None,
    },
    // Depth-2 twin of the case above over `path-nested-depth-two`:
    // both declaration frames strip and the re-expression is exact.
    Case {
        kind: EditKind::VisPathNestedStripDepth2Exact, name: "vis-path-nested-strip-depth2-exact",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod a {
    mod b {
        fn helper() -> u32 {
            1
        }
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod a {
    mod b {
        #[path = "../../child.rs"]
        mod child;
    }
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub(super) fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Visibility],
        must_mention: None,
    },
    // Residual twin of the depth-1 exact case: the declaration chain
    // strips `mod m`, but `mod inner` survives in the child, so the
    // pre-move scope (`m::inner`) is narrower than what head
    // `pub(super)` denotes (the child module). The nested allowlist
    // refuses the moved `mod inner` twin first: its path is gone with
    // no same-module re-import, and the widened secret stays residual.
    Case {
        kind: EditKind::VisPathNestedStripDepth1Residual, name: "vis-path-nested-strip-depth1-residual-is-widening",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    mod inner {
        fn secret() -> u32 {
            7
        }
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    #[path = "../child.rs"]
    mod child;
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
mod inner {
    pub(super) fn secret() -> u32 {
        7
    }
}
"#),
        ],
        path_loaded: &[],
        expect: Expect::Refusal("not provable as pure move: mod `inner` needs a same-module re-import"),
        allowed: &[],
        must_mention: None,
    },
    // Residual twin of the depth-2 exact case: both declaration
    // frames strip and the surviving `mod inner` still widens. The
    // nested allowlist refuses the moved `mod inner` twin first: its
    // path is gone with no same-module re-import, and the widened
    // secret stays residual.
    Case {
        kind: EditKind::VisPathNestedStripDepth2Residual, name: "vis-path-nested-strip-depth2-residual-is-widening",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod a {
    mod b {
        mod inner {
            fn secret() -> u32 {
                7
            }
        }
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod a {
    mod b {
        #[path = "../../child.rs"]
        mod child;
    }
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
mod inner {
    pub(super) fn secret() -> u32 {
        7
    }
}
"#),
        ],
        path_loaded: &[],
        expect: Expect::Refusal("not provable as pure move: mod `inner` needs a same-module re-import"),
        allowed: &[],
        must_mention: None,
    },
    // Tests-out member twin of the free-item widening case: a method
    // extracted from `mod tests` keeps its `impl` frame, but the
    // extracted module frame never strips, so `pub(super)` in the
    // test file still widens past the pre-move test scope.
    // Same-chain anchor under a nested declaration: a nested `#[path]`
    // declaration exists for the pair (under `mod n`), but the moved
    // item keeps its own chain (`mod m` moves whole into the child),
    // so the base chain does not strip to the head chain past the
    // declaration chain and no strip applies. Still a widening.
    // The nested allowlist refuses the moved top-level `mod m` twin
    // first: it comes from outside the declaration module.
    Case {
        kind: EditKind::VisPathNestedStripSameChain, name: "vis-path-nested-same-chain-no-strip-is-widening",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    fn secret() -> u32 {
        7
    }
}

mod n {
    fn keeper() -> u32 {
        3
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod n {
    #[path = "../child.rs"]
    mod child;

    fn keeper() -> u32 {
        3
    }
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
mod m {
    pub(super) fn secret() -> u32 {
        7
    }
}
"#),
        ],
        path_loaded: &[],
        expect: Expect::Refusal("not provable as pure move: mod `m` moved from outside the declaration module"),
        allowed: &[],
        must_mention: None,
    },
    // A top-level item narrowed into a nested child: the base chain is
    // empty, so it cannot strip past the declaration chain, and the
    // head `pub(super)` names `crate::parent::m` instead of the base
    // `crate::parent`. Evaluating the raw empty residual as if the
    // child were direct would grant a non-exact re-expression (and
    // break the unchanged caller, which may no longer name `helper`).
    Case {
        kind: EditKind::VisPathNestedStripTopLevelNarrows, name: "vis-path-nested-strip-toplevel-narrows",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

fn caller() -> u32 {
    helper() + 1
}

mod m {
    fn occupant() -> u32 {
        0
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn caller() -> u32 {
    helper() + 1
}

mod m {
    #[path = "../child.rs"]
    mod child;

    fn occupant() -> u32 {
        0
    }
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub(super) fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::VisibilityWidened]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("helper"),
    },
    // Transparent-`impl` twin of the narrowing case above: owner and
    // member move together (a private owner, so no facade obligation
    // couples this strip check to facade placement), but the member
    // chain never sat inside the declaration ancestry, so the
    // private-to-`pub(super)` step is not an exact re-expression. The
    // nested allowlist refuses the moved top-level owner first: it
    // comes from outside the declaration module.
    Case {
        kind: EditKind::VisPathNestedStripImplMemberOutside, name: "vis-path-nested-strip-impl-member-outside",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
struct Engine {
    seed: u32,
}

impl Engine {
    fn run(&self) -> u32 {
        self.seed
    }
}

mod m {
    fn occupant() -> u32 {
        0
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    #[path = "../child.rs"]
    mod child;

    fn occupant() -> u32 {
        0
    }
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
struct Engine {
    seed: u32,
}

impl Engine {
    pub(super) fn run(&self) -> u32 {
        self.seed
    }
}
"#),
        ],
        path_loaded: &[],
        expect: Expect::Refusal("not provable as pure move: struct `Engine` moved from outside the declaration module"),
        allowed: &[],
        must_mention: None,
    },
    // Transparent-`extern` twin: the foreign block moves whole into
    // the nested child, but its chain never sat inside the declaration
    // ancestry, so the private-to-`pub(super)` step is not an exact
    // re-expression.
    Case {
        kind: EditKind::VisPathNestedStripExternOutside, name: "vis-path-nested-strip-extern-outside",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
unsafe extern "C" {
    fn foreign(seed: u32) -> u32;
}

mod m {
    fn occupant() -> u32 {
        0
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    #[path = "../child.rs"]
    mod child;

    fn occupant() -> u32 {
        0
    }
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
unsafe extern "C" {
    pub(super) fn foreign(seed: u32) -> u32;
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::VisibilityWidened]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("foreign"),
    },
    // Struct-field twin: the field pair shares the item's failed
    // validation, so a private-to-`pub(super)` field step outside the
    // declaration ancestry refuses like the item step does.
    Case {
        kind: EditKind::VisPathNestedStripFieldOutside, name: "vis-path-nested-strip-field-outside",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
struct Point {
    x: u32,
}

mod m {
    fn occupant() -> u32 {
        0
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    #[path = "../child.rs"]
    mod child;

    fn occupant() -> u32 {
        0
    }
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
struct Point {
    pub(super) x: u32,
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::VisibilityWidened]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("field 0"),
    },
    Case {
        kind: EditKind::VisTestsOutMemberPrivateToSuper, name: "vis-tests-out-member-private-to-pub-super-is-widening",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn top() -> u32 {
    2
}

#[cfg(test)]
mod tests {
    struct Harness {
        v: u64,
    }

    impl Harness {
        fn harvest(&self) -> u64 {
            self.v
        }
    }

    #[test]
    fn counts() {
        let unit = Harness { v: 7 };
        assert_eq!(unit.harvest(), 7);
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn top() -> u32 {
    2
}

#[cfg(test)]
mod tests;
"#),
            ("src/parent/tests.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
struct Harness {
    v: u64,
}

impl Harness {
    pub(super) fn harvest(&self) -> u64 {
        self.v
    }
}

#[test]
fn counts() {
    let unit = Harness { v: 7 };
    assert_eq!(unit.harvest(), 7);
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::VisibilityWidened]),
        allowed: &[AllowedKind::TestsOut, AllowedKind::NewFileHeader],
        must_mention: Some("harvest"),
    },
    Case {
        kind: EditKind::VisMethodToSuper, name: "vis-method-private-to-pub-super",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub struct Engine {
    pub tick: u64,
}

impl Engine {
    fn rest(&self) -> u64 {
        self.tick
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

use self::child::*;

pub struct Engine {
    pub tick: u64,
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
use super::*;

impl Engine {
    pub(super) fn rest(&self) -> u64 {
        self.tick
    }
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Facade, AllowedKind::Facade, AllowedKind::Visibility],
        must_mention: None,
    },
    Case {
        kind: EditKind::VisSuperToPubInInlineMod, name: "vis-pub-super-to-exact-inline-path",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn top() -> u32 {
    2
}

mod inner {
    pub(super) fn secret() -> u32 {
        7
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs

mod inner {
    pub(in crate::parent) fn secret() -> u32 {
        7
    }
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Visibility],
        must_mention: None,
    },
    // The `pub(super)`-to-`pub(in …)` arm proves the parent from the
    // base chain, so a nested declaration does not change it: the
    // base parent is still the file module, and the head path names
    // it exactly. The re-export sits inside the declaring module,
    // where the nested child resolves.
    Case {
        kind: EditKind::VisSuperToPubInNestedDecl, name: "vis-pub-super-to-exact-nested-decl-path",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    pub(super) fn secret() -> u32 {
        7
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    #[path = "../child.rs"]
    mod child;

    pub(in crate::parent) use self::child::*;
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub(in crate::parent) fn secret() -> u32 {
    7
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Visibility, AllowedKind::Facade],
        must_mention: None,
    },
    Case {
        kind: EditKind::VisSuperToPubIn, name: "vis-pub-super-to-pub-in",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub(super) fn secret() -> u32 {
    7
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub(in crate) use self::child::*;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub(in crate) fn secret() -> u32 {
    7
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Visibility, AllowedKind::Facade],
        must_mention: None,
    },
    Case {
        kind: EditKind::FacadeRootPub, name: "pub-use-of-child-item",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub use self::child::*;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
use super::*;

fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::UseChanged]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Facade],
        must_mention: Some("over-wide"),
    },
    Case {
        kind: EditKind::HelperSuperImport, name: "root-helper-use-super",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    super::top()
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

use super::{top};

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
use super::*;

fn helper() -> u32 {
    super::top()
}
"#),
        ],
        // Round 3: R8 helper-import proofs are subsumed by the fail-closed
        // rule — any `super` in a recipe-moved item refuses, proved or not.
        path_loaded: &[], expect: Expect::Refusal("super path"),
        allowed: &[],
        must_mention: None,
    },
    Case {
        kind: EditKind::HelperNamedImport, name: "root-helper-use-child-name",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    helper()
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

use self::child::helper;

pub fn top() -> u32 {
    helper()
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
use super::*;

fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("is not visible in"),
        allowed: &[],
        must_mention: None,
    },
    // A named helper import of a nested-only name: the child holds
    // `helper` solely inside an inline module, so the top-level
    // import resolves nowhere and refuses.
    Case {
        kind: EditKind::HelperNamedImport, name: "root-helper-import-nested-only-refused",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub use self::child::helper;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
mod inner {
    pub fn helper() -> u32 {
        1
    }
}
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("is not visible in"),
        allowed: &[],
        must_mention: None,
    },
    Case {
        kind: EditKind::HelperNamedImport, name: "root-helper-import-unknown-name",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

use self::child::nope;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        // The imported name must exist in the child (Q189).
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::UseChanged]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("import of unknown name"),
    },
    Case {
        kind: EditKind::DuplicateDecls, name: "duplicate-target-two-decl-names",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    fn helper() -> u32 {
        1
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    #[path = "../a.rs"]
    mod a;

    #[path = "../a.rs"]
    mod b;
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/a.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        // Two names, one target: the second declaration dies at the
        // named-child gate (which fires before the form check), not at
        // the duplicate-name gate (Q153b).
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::ModChanged]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("duplicate declaration of src/parent/a.rs"),
    },
    Case {
        kind: EditKind::TestsOut, name: "tests-out-extraction",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub struct Widget {
    pub hits: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_hits() {
        let widget = Widget { hits: 1 };
        assert_eq!(widget.hits, 1);
    }

    #[test]
    #[ignore = "needs hardware"]
    fn slow_path() {
        assert!(true);
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub struct Widget {
    pub hits: u64,
}

#[cfg(test)]
mod tests;
"#),
            ("src/parent/tests.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
use super::*;

#[test]
fn counts_hits() {
    let widget = Widget { hits: 1 };
    assert_eq!(widget.hits, 1);
}

#[test]
#[ignore = "needs hardware"]
fn slow_path() {
    assert!(true);
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::TestsOut, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    Case {
        kind: EditKind::TestsOutPathForm, name: "tests-out-in-path-loaded-root",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn top() -> u32 {
    2
}

#[cfg(test)]
mod tests {
    #[test]
    fn counts() {
        assert!(true);
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn top() -> u32 {
    2
}

#[cfg(test)]
#[path = "parent/tests.rs"]
mod tests;
"#),
            ("src/parent/tests.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
#[test]
fn counts() {
    assert!(true);
}
"#),
        ],
        // The loader is modeled: the `#[path]` form a path-loaded
        // root requires validates like the plain form elsewhere.
        path_loaded: &["src/parent.rs"], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::TestsOut, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    Case {
        kind: EditKind::RecipePathForm, name: "recipe-split-in-path-loaded-root",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "parent/child.rs"]
mod child;

use self::child::*;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
use super::*;

fn helper() -> u32 {
    1
}
"#),
        ],
        // The loader is modeled: the `#[path]` form a path-loaded
        // root requires validates like the plain form elsewhere.
        path_loaded: &["src/parent.rs"], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Facade, AllowedKind::Facade],
        must_mention: None,
    },
    Case {
        kind: EditKind::TestsRootPathForm, name: "split-of-tests-crate-root",
        base: &[("tests/foo.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[test]
fn works() {
    assert!(true);
}

#[test]
fn stays() {
    assert!(true);
}
"#)],
        head: &[
            ("tests/foo.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "foo/child.rs"]
mod child;

#[test]
fn stays() {
    assert!(true);
}
"#),
            ("tests/foo/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: tests/foo.rs
#[test]
fn works() {
    assert!(true);
}
"#),
        ],
        // The loader is modeled: the `#[path]` form a tests root
        // requires validates like the plain form elsewhere.
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    Case {
        kind: EditKind::TestsRootPathForm, name: "tests-out-from-tests-root-needs-path",
        base: &[("tests/foo.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child {
    fn helper() -> u32 {
        1
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("tests/foo.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "foo/child.rs"]
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("tests/foo/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: tests/foo.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        // The test-root form arm is the only needs_path source for an
        // extraction (the plain-root arm skips tests-out): dropping it
        // flips this case to WrongDeclForm (Q141).
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::TestsOut, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    Case {
        kind: EditKind::ModRsChild, name: "child-of-mod-rs",
        base: &[("src/a/mod.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/a/mod.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/a/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/a/mod.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    Case {
        kind: EditKind::Whitespace, name: "whitespace-only",
        base: &[("src/parent.rs", "pub fn f() -> u32 {\n    40 + 2\n}\n")],
        head: &[("src/parent.rs", "pub fn f()->u32{40+2}")],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[],
        must_mention: None,
    },
    Case {
        kind: EditKind::CommentKept, name: "comments-move-with-items",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
// The helper.
/* block note */
fn helper() -> u32 {
    1 // trailing
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
// The helper.
/* block note */
fn helper() -> u32 {
    1 // trailing
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    Case {
        kind: EditKind::DedentBlockComment, name: "dedented-block-comment",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn top() -> u32 {
    2
}

#[cfg(test)]
mod tests {
    #[test]
    fn t() {
        /* multi
           line */
        assert!(true);
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn top() -> u32 {
    2
}

#[cfg(test)]
mod tests;
"#),
            ("src/parent/tests.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
#[test]
fn t() {
    /* multi
    line */
    assert!(true);
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::TestsOut, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    Case {
        kind: EditKind::DocLiteralKept, name: "doc-comment-kept",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
/// The  cache.
pub struct Widget {
    pub hits: u64,
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub use self::child::*;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
/// The  cache.
pub struct Widget {
    pub hits: u64,
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Facade],
        must_mention: None,
    },
    Case {
        kind: EditKind::EmptyImplMoved, name: "empty-impl-moves",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub struct S;

pub trait Marker {}

impl Marker for S {}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub struct S;

pub trait Marker {}

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
impl Marker for S {}
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("without an import"),
        allowed: &[],
        must_mention: None,
    },
    Case {
        kind: EditKind::NewImplHeader, name: "new-impl-header-equal-to-base",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub struct S;

impl S {
    pub fn a(&self) -> u32 {
        1
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub struct S;

impl S {
    pub fn a(&self) -> u32 {
        1
    }
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
impl S {}
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("without an import"),
        allowed: &[],
        must_mention: None,
    },
    Case {
        kind: EditKind::GenericsKept, name: "generics-and-where-kept",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub struct Store<T>(pub T);

impl<T> Store<T> where T: Clone {
    pub fn get(&self) -> T {
        self.0.clone()
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub struct Store<T>(pub T);

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
impl<T> Store<T> where T: Clone {
    pub fn get(&self) -> T {
        self.0.clone()
    }
}
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("without an import"),
        allowed: &[],
        must_mention: None,
    },
    Case {
        kind: EditKind::NestedInlineMove, name: "nested-inline-module-moves-whole",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub mod outer {
    pub fn f() -> u32 {
        1
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub use self::child::*;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub mod outer {
    pub fn f() -> u32 {
        1
    }
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Facade],
        must_mention: None,
    },
    Case {
        kind: EditKind::TwoImplsSameMethod, name: "same-method-two-impls",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub struct A;

pub struct B;

impl A {
    pub fn f(&self) -> u32 {
        1
    }
}

impl B {
    pub fn f(&self) -> u32 {
        2
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub struct A;

pub struct B;

impl A {
    pub fn f(&self) -> u32 {
        1
    }
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
impl B {
    pub fn f(&self) -> u32 {
        2
    }
}
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("without an import"),
        allowed: &[],
        must_mention: None,
    },
    Case {
        kind: EditKind::TraitVsInherent, name: "trait-against-inherent",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub struct S;

pub trait T {
    fn f(&self);
}

impl S {
    pub fn f(&self) -> u32 {
        1
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub struct S;

pub trait T {
    fn f(&self);
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
impl S {
    pub fn f(&self) -> u32 {
        1
    }
}
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("without an import"),
        allowed: &[],
        must_mention: None,
    },
    Case {
        kind: EditKind::AssocConstType, name: "assoc-const-and-type-move",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub struct S;

impl S {
    pub const C: u32 = 1;
    pub type O = u32;
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub struct S;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
impl S {
    pub const C: u32 = 1;
    pub type O = u32;
}
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("without an import"),
        allowed: &[],
        must_mention: None,
    },
    Case {
        kind: EditKind::NegLiteral, name: "negative-literal-kept",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn f() -> i32 {
    -42
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn f() -> i32 {
    -42
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    Case {
        kind: EditKind::RawString, name: "raw-string-kept",
        base: &[("src/parent.rs", r##"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn f() -> &'static str {
    r#"a // b /* c */"#
}

pub fn top() -> u32 {
    2
}
"##)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r##"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn f() -> &'static str {
    r#"a // b /* c */"#
}
"##),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    Case {
        kind: EditKind::R16IncludeMoves, name: "root-relative-include-moves",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn data() -> &'static str {
    include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/data/x.txt"))
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn data() -> &'static str {
    include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/data/x.txt"))
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    Case {
        kind: EditKind::UseInTestsOut, name: "use-moves-with-tests-out",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn top() -> u32 {
    2
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts() {
        assert!(true);
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn top() -> u32 {
    2
}

#[cfg(test)]
mod tests;
"#),
            ("src/parent/tests.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
use super::*;

#[test]
fn counts() {
    assert!(true);
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::TestsOut, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    Case {
        kind: EditKind::ExternBlockMove, name: "extern-members-move",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
unsafe extern "C" {
    fn foreign(input: u32) -> u32;
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
unsafe extern "C" {
    fn foreign(input: u32) -> u32;
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    // Foreign functions classify real visibilities and sit behind a
    // transparent `extern` frame, so a top-level private-to-`pub(super)`
    // re-expression grants exactly like a method in an `impl` block.
    Case {
        kind: EditKind::VisExternFnToSuper, name: "vis-extern-fn-private-to-pub-super",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
unsafe extern "C" {
    fn foreign(input: u32) -> u32;
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
unsafe extern "C" {
    pub(super) fn foreign(input: u32) -> u32;
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Visibility],
        must_mention: None,
    },
    Case {
        kind: EditKind::TraitMembersMove, name: "trait-members-move",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub trait T {
    fn f(&self);
    const C: u32;
    type O;
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub use self::child::*;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub trait T {
    fn f(&self);
    const C: u32;
    type O;
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Facade],
        must_mention: None,
    },
    Case {
        kind: EditKind::StaticConstTypeMove, name: "const-static-type-union-enum-move",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub const C: u32 = 1;

pub static S: u32 = 2;

pub type A = u32;

pub union U {
    pub x: u32,
}

pub enum E {
    V,
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub use self::child::*;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub const C: u32 = 1;

pub static S: u32 = 2;

pub type A = u32;

pub union U {
    pub x: u32,
}

pub enum E {
    V,
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Facade],
        must_mention: None,
    },
    Case {
        kind: EditKind::CfgAttrKept, name: "cfg-item-moves",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[cfg(feature = "x")]
pub fn gated() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub use self::child::*;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
#[cfg(feature = "x")]
pub fn gated() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Facade],
        must_mention: None,
    },
    Case {
        kind: EditKind::IncludedIdentMoves, name: "include-named-ident-moves",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn included_items() -> u32 {
    3
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn included_items() -> u32 {
    3
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    Case {
        kind: EditKind::PinnedStays, name: "pinned-items-stay",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn who() -> &'static str {
    module_path!()
}

fn helper() -> u32 {
    1
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

fn who() -> &'static str {
    module_path!()
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    Case {
        kind: EditKind::CommentInStringKept, name: "comment-markers-in-string",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn f() -> &'static str {
    "// not a comment /* nor this */"
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn f() -> &'static str {
    "// not a comment /* nor this */"
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    Case {
        kind: EditKind::MacroCallMoved, name: "macro-call-moves",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
my_macro!(a, b);

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
my_macro!(a, b);
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    Case {
        kind: EditKind::ChangedBody, name: "changed-body",
        base: &[("src/parent.rs", "pub fn compute() -> u32 {\n    40 + 2\n}\n")],
        head: &[("src/parent.rs", "pub fn compute() -> u32 {\n    40 + 3\n}\n")],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::ChangedTokens]),
        allowed: &[],
        must_mention: Some("compute"),
    },
    Case {
        kind: EditKind::ChangedString, name: "string-literal-body-edit",
        base: &[("src/parent.rs", "fn message() -> &'static str {\n    \"a  b\"\n}\n")],
        head: &[("src/parent.rs", "fn message() -> &'static str {\n    \"a b\"\n}\n")],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::ChangedTokens]),
        allowed: &[],
        must_mention: Some("message"),
    },
    Case {
        kind: EditKind::ChangedDoc, name: "doc-literal-edit",
        base: &[("src/parent.rs", "/// The  cache.\npub struct Widget;\n")],
        head: &[("src/parent.rs", "/// The cache.\npub struct Widget;\n")],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::ChangedTokens]),
        allowed: &[],
        must_mention: Some("Widget"),
    },
    Case {
        kind: EditKind::ChangedWhere, name: "impl-where-clause-dropped",
        base: &[("src/parent.rs", "pub struct Store<T>(pub T);\n\nimpl<T> Store<T> where T: Clone {\n    pub fn get(&self) -> T {\n        self.0.clone()\n    }\n}\n")],
        head: &[("src/parent.rs", "pub struct Store<T>(pub T);\n\nimpl<T> Store<T> {\n    pub fn get(&self) -> T {\n        self.0.clone()\n    }\n}\n")],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::EnvelopeChanged]),
        allowed: &[],
        must_mention: Some("Store::get"),
    },
    Case {
        kind: EditKind::ChangedGenerics, name: "impl-generics-changed",
        base: &[("src/parent.rs", "pub struct S;\n\nimpl S {\n    pub fn f(&self) {}\n}\n")],
        head: &[("src/parent.rs", "pub struct S;\n\nimpl<T> S {\n    pub fn f(&self) {}\n}\n")],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::EnvelopeChanged]),
        allowed: &[],
        must_mention: Some("S::f"),
    },
    Case {
        kind: EditKind::ChangedImplAttr, name: "impl-attribute-changed",
        base: &[("src/parent.rs", "pub struct S;\n\n#[cfg(feature = \"x\")]\nimpl S {\n    pub fn f(&self) {}\n}\n")],
        head: &[("src/parent.rs", "pub struct S;\n\n#[cfg(feature = \"y\")]\nimpl S {\n    pub fn f(&self) {}\n}\n")],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::EnvelopeChanged]),
        allowed: &[],
        must_mention: Some("S::f"),
    },
    Case {
        kind: EditKind::ChangedMethodBody, name: "method-body-changed",
        base: &[("src/parent.rs", "pub struct S;\n\nimpl S {\n    pub fn m(&self) -> u32 {\n        1\n    }\n}\n")],
        head: &[("src/parent.rs", "pub struct S;\n\nimpl S {\n    pub fn m(&self) -> u32 {\n        2\n    }\n}\n")],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::ChangedTokens]),
        allowed: &[],
        must_mention: Some("S::m"),
    },
    Case {
        kind: EditKind::ShrSpaced, name: "shr-against-spaced",
        base: &[("src/parent.rs", "pub fn f() -> Vec<Vec<u8>> {\n    Vec::new()\n}\n")],
        head: &[("src/parent.rs", "pub fn f() -> Vec<Vec<u8> > {\n    Vec::new()\n}\n")],
        // Both parse to the same generics; only opaque token streams keep
        // joint/alone spacing (see MacroBodyPunct below).
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[],
        must_mention: None,
    },
    Case {
        kind: EditKind::MacroBodyPunct, name: "macro-body-joint-spacing",
        base: &[("src/parent.rs", "my_macro!(a::b);\n")],
        head: &[("src/parent.rs", "my_macro!(a: :b);\n")],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::ChangedTokens]),
        allowed: &[],
        must_mention: Some("my_macro"),
    },
    Case {
        kind: EditKind::ItemDropped, name: "item-dropped",
        base: &[("src/parent.rs", "pub fn kept() -> u32 {\n    1\n}\n\npub fn dropped() -> u32 {\n    2\n}\n")],
        head: &[("src/parent.rs", "pub fn kept() -> u32 {\n    1\n}\n")],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::Missing]),
        allowed: &[],
        must_mention: Some("dropped"),
    },
    Case {
        kind: EditKind::ItemDuplicated, name: "item-duplicated",
        base: &[("src/parent.rs", "pub fn once() -> u32 {\n    1\n}\n")],
        head: &[("src/parent.rs", "pub fn once() -> u32 {\n    1\n}\n\npub fn once() -> u32 {\n    1\n}\n")],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::Added]),
        allowed: &[],
        must_mention: Some("once"),
    },
    Case {
        kind: EditKind::AddedUse, name: "added-arbitrary-use",
        base: &[("src/parent.rs", "pub fn f() -> u32 {\n    1\n}\n")],
        head: &[("src/parent.rs", "use std::collections::HashMap;\n\npub fn f() -> u32 {\n    1\n}\n")],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::UseChanged]),
        allowed: &[],
        must_mention: Some("HashMap"),
    },
    Case {
        kind: EditKind::RemovedUse, name: "removed-use",
        base: &[("src/parent.rs", "use std::collections::HashMap;\n\npub fn f() -> u32 {\n    1\n}\n")],
        head: &[("src/parent.rs", "pub fn f() -> u32 {\n    1\n}\n")],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::UseChanged]),
        allowed: &[],
        must_mention: Some("HashMap"),
    },
    Case {
        kind: EditKind::EditedUse, name: "edited-use",
        base: &[("src/parent.rs", "use a::B;\n\npub fn f() -> u32 {\n    1\n}\n")],
        head: &[("src/parent.rs", "use a::C;\n\npub fn f() -> u32 {\n    1\n}\n")],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::UseChanged, ViolationKind::UseChanged]),
        allowed: &[],
        must_mention: Some("a ::"),
    },
    Case {
        kind: EditKind::PubUseElsewhere, name: "pub-use-of-foreign-item",
        base: &[("src/parent.rs", "pub fn c() -> u32 {\n    1\n}\n")],
        head: &[("src/parent.rs", "pub use elsewhere::Thing;\n\npub fn c() -> u32 {\n    1\n}\n")],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::UseChanged]),
        allowed: &[],
        must_mention: Some("elsewhere"),
    },
    Case {
        kind: EditKind::NonFacadeChildUse, name: "non-facade-use-in-child",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
use std::fmt;

fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::UseChanged]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("fmt"),
    },
    Case {
        kind: EditKind::ChildUseWithAttr, name: "attributed-facade-in-child",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
#[allow(dead_code)]
use super::*;

fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::UseChanged]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("attributed"),
    },
    Case {
        kind: EditKind::EnvelopeSameFile, name: "item-moves-between-inline-modules",
        base: &[("src/parent.rs", "mod one {\n    pub fn f() -> u32 {\n        1\n    }\n}\n\nmod two {}\n")],
        head: &[("src/parent.rs", "mod one {}\n\nmod two {\n    pub fn f() -> u32 {\n        1\n    }\n}\n")],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::EnvelopeChanged]),
        allowed: &[],
        must_mention: Some("[mod one] -> [mod two]"),
    },
    Case {
        kind: EditKind::EnvelopeOtherFile, name: "item-moves-between-roots",
        base: &[
            ("src/a.rs", "pub fn f() -> u32 {\n    1\n}\n\npub fn keep() -> u32 {\n    0\n}\n"),
            ("src/b.rs", "pub fn other() -> u32 {\n    3\n}\n"),
        ],
        head: &[
            ("src/a.rs", "pub fn keep() -> u32 {\n    0\n}\n"),
            ("src/b.rs", "pub fn other() -> u32 {\n    3\n}\n\npub fn f() -> u32 {\n    1\n}\n"),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::EnvelopeChanged]),
        allowed: &[],
        must_mention: Some("same envelope, files do not correspond"),
    },
    Case {
        kind: EditKind::ModAttrChanged, name: "inline-mod-attribute-changed",
        base: &[("src/parent.rs", "#[cfg(test)]\nmod tests {\n    #[test]\n    fn counts() {\n        assert!(true);\n    }\n}\n")],
        head: &[("src/parent.rs", "#[cfg(not(test))]\nmod tests {\n    #[test]\n    fn counts() {\n        assert!(true);\n    }\n}\n")],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::ModChanged, ViolationKind::EnvelopeChanged]),
        allowed: &[],
        must_mention: Some("tests"),
    },
    Case {
        kind: EditKind::CfgAddedToModLine, name: "cfg-added-to-mod-line",
        base: &[("src/parent.rs", "mod sub;\n\npub fn f() -> u32 {\n    1\n}\n")],
        head: &[("src/parent.rs", "#[cfg(test)]\nmod sub;\n\npub fn f() -> u32 {\n    1\n}\n")],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::ModChanged]),
        allowed: &[],
        must_mention: Some("sub"),
    },
    Case {
        kind: EditKind::LoneModDecl, name: "lone-mod-decl",
        base: &[("src/parent.rs", "pub fn f() -> u32 {\n    1\n}\n")],
        head: &[("src/parent.rs", "mod child;\n\npub fn f() -> u32 {\n    1\n}\n")],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::ModChanged]),
        allowed: &[],
        must_mention: Some("child"),
    },
    Case {
        kind: EditKind::DeclNamesExisting, name: "decl-names-existing-file",
        base: &[
            ("src/a.rs", "pub fn a() -> u32 {\n    1\n}\n"),
            ("src/b.rs", "pub fn b() -> u32 {\n    2\n}\n"),
        ],
        head: &[
            ("src/a.rs", "#[path = \"b.rs\"]\nmod b;\n\npub fn a() -> u32 {\n    1\n}\n"),
            ("src/b.rs", "pub fn b() -> u32 {\n    2\n}\n"),
        ],
        // The loader is modeled: naming an existing file from a new
        // declaration is a module-structure change.
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::ModChanged]),
        allowed: &[],
        must_mention: None,
    },
    Case {
        kind: EditKind::DeclGainsPub, name: "decl-gains-pub",
        base: &[("src/parent.rs", "mod sub;\n\npub fn f() -> u32 {\n    1\n}\n")],
        head: &[("src/parent.rs", "pub mod sub;\n\npub fn f() -> u32 {\n    1\n}\n")],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::ModChanged]),
        allowed: &[],
        must_mention: Some("sub"),
    },
    Case {
        kind: EditKind::OrphanChild, name: "child-not-declared",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::EnvelopeChanged, ViolationKind::ModChanged]),
        allowed: &[AllowedKind::NewFileHeader],
        must_mention: Some("not declared"),
    },
    Case {
        kind: EditKind::RecipeDeclWithAttr, name: "recipe-decl-with-cfg",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[cfg(test)]
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::EnvelopeChanged, ViolationKind::ModChanged]),
        allowed: &[AllowedKind::NewFileHeader],
        must_mention: Some("attribute other than"),
    },
    Case {
        kind: EditKind::RecipeDeclPub, name: "recipe-decl-pub",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::EnvelopeChanged, ViolationKind::ModChanged]),
        allowed: &[AllowedKind::NewFileHeader],
        must_mention: Some("not private"),
    },
    Case {
        kind: EditKind::MacroMoved, name: "macro-definition-moved",
        base: &[
            ("src/a.rs", "macro_rules! foo {\n    () => {\n        1\n    };\n}\n"),
            ("src/b.rs", "pub fn other() -> u32 {\n    0\n}\n"),
        ],
        head: &[
            ("src/a.rs", ""),
            (
                "src/b.rs",
                "pub fn other() -> u32 {\n    0\n}\n\nmacro_rules! foo {\n    () => {\n        1\n    };\n}\n",
            ),
        ],
        path_loaded: &[], expect: Expect::Refusal("macro textual scope"),
        allowed: &[],
        must_mention: None,
    },
    Case {
        kind: EditKind::MacroDefEdited, name: "macro-definition-edited",
        base: &[("src/parent.rs", "macro_rules! foo {\n    () => {\n        1\n    };\n}\n")],
        head: &[("src/parent.rs", "macro_rules! foo {\n    () => {\n        2\n    };\n}\n")],
        path_loaded: &[], expect: Expect::Refusal("macro textual scope"),
        allowed: &[],
        must_mention: None,
    },
    Case {
        kind: EditKind::PinnedModulePath, name: "module-path-item-moved",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn who() -> &'static str {
    module_path!()
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn who() -> &'static str {
    module_path!()
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::PinnedMoved]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("module_path"),
    },
    Case {
        kind: EditKind::PinnedInclude, name: "include-item-moved",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn frag() {
    include!("frag.rs");
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn frag() {
    include!("frag.rs");
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::PinnedMoved]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("include"),
    },
    Case {
        kind: EditKind::PinnedIncludeStr, name: "relative-include-str-moved",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn data() -> &'static str {
    include_str!("../data/x.txt")
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn data() -> &'static str {
    include_str!("../data/x.txt")
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::PinnedMoved]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("include"),
    },
    Case {
        kind: EditKind::PinnedDoctest, name: "doctest-item-moved",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
/// Adds one.
///
/// ```
/// let x = f(1);
/// ```
pub fn f(x: u32) -> u32 {
    x + 1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub use self::child::*;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
/// Adds one.
///
/// ```
/// let x = f(1);
/// ```
pub fn f(x: u32) -> u32 {
    x + 1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::PinnedMoved]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Facade],
        must_mention: Some("doctest"),
    },
    Case {
        kind: EditKind::VisToPub, name: "vis-private-to-pub",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn secret() -> u32 {
    7
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub use self::child::*;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub fn secret() -> u32 {
    7
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::VisibilityWidened]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Facade],
        must_mention: Some("secret"),
    },
    Case {
        kind: EditKind::VisToPubCrate, name: "vis-private-to-pub-crate",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn secret() -> u32 {
    7
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub(crate) use self::child::*;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub(crate) fn secret() -> u32 {
    7
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::VisibilityWidened]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Facade],
        must_mention: Some("secret"),
    },
    Case {
        kind: EditKind::VisToPubInPath, name: "vis-private-to-pub-in",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn secret() -> u32 {
    7
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub(in crate::engine) use self::child::*;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub(in crate::engine) fn secret() -> u32 {
    7
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::VisibilityWidened]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Facade],
        must_mention: Some("secret"),
    },
    Case {
        kind: EditKind::VisChangedSameFile, name: "vis-changed-unmoved",
        base: &[("src/parent.rs", "fn f() -> u32 {\n    1\n}\n")],
        head: &[("src/parent.rs", "pub fn f() -> u32 {\n    1\n}\n")],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::VisibilityWidened]),
        allowed: &[],
        must_mention: Some("fn f"),
    },
    Case {
        kind: EditKind::VisTwoPubInPaths, name: "two-pub-in-paths",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub(super) fn one() -> u32 {
    1
}

pub(super) fn two() -> u32 {
    2
}

pub fn top() -> u32 {
    3
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    3
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub(in crate::one) fn one() -> u32 {
    1
}

pub(in crate::two) fn two() -> u32 {
    2
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::UseChanged, ViolationKind::VisibilityWidened, ViolationKind::VisibilityWidened]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("pub(in crate :: one)"),
    },
    Case {
        kind: EditKind::VisFieldToPub, name: "vis-field-to-pub",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub struct Point {
    x: u32,
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub use self::child::*;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub struct Point {
    pub x: u32,
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::VisibilityWidened]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Facade],
        must_mention: Some("Point"),
    },
    Case {
        kind: EditKind::HeaderMissing, name: "new-file-without-header",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", "fn helper() -> u32 {\n    1\n}\n"),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::EnvelopeChanged, ViolationKind::HeaderInvalid, ViolationKind::ModChanged]),
        allowed: &[],
        must_mention: Some("split-from"),
    },
    Case {
        kind: EditKind::HeaderWrongRoot, name: "split-from-names-wrong-root",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/other.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::EnvelopeChanged, ViolationKind::HeaderInvalid, ViolationKind::ModChanged]),
        allowed: &[],
        must_mention: Some("src/other.rs"),
    },
    Case {
        kind: EditKind::HeaderSpdxMismatch, name: "spdx-differs-from-root",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Someone Else <else@example.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::HeaderInvalid]),
        allowed: &[AllowedKind::RecipeModule],
        must_mention: Some("SPDX"),
    },
    Case {
        kind: EditKind::HeaderExtraInner, name: "extra-inner-attribute",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
//! Extra module docs.
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::HeaderInvalid]),
        allowed: &[AllowedKind::RecipeModule],
        must_mention: Some("inner attributes"),
    },
    Case {
        kind: EditKind::HeaderMisplaced, name: "child-outside-root-directory",
        base: &[("tests/foo.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[test]
fn works() {
    assert!(true);
}

#[test]
fn stays() {
    assert!(true);
}
"#)],
        head: &[
            ("tests/foo.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "bar.rs"]
mod bar;

#[test]
fn stays() {
    assert!(true);
}
"#),
            ("tests/bar.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: tests/foo.rs
#[test]
fn works() {
    assert!(true);
}
"#),
        ],
        // The loader is modeled: the beside-the-root target is
        // outside the root's flat child directory and off the stem.
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::HeaderInvalid, ViolationKind::WrongDeclForm, ViolationKind::EnvelopeChanged]),
        allowed: &[],
        must_mention: None,
    },
    Case {
        kind: EditKind::WrongFormPlainInPath, name: "plain-decl-in-path-loaded-root",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &["src/parent.rs"], expect: Expect::Violations(&[ViolationKind::EnvelopeChanged, ViolationKind::WrongDeclForm, ViolationKind::ModChanged]),
        allowed: &[AllowedKind::NewFileHeader],
        must_mention: Some("resolves to"),
    },
    Case {
        kind: EditKind::WrongFormPathInPlain, name: "path-decl-in-ordinary-root",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "parent/child.rs"]
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        // The loader is modeled: the `#[path]` value resolves to the
        // tied child, but an ordinary root requires the plain form.
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::WrongDeclForm, ViolationKind::EnvelopeChanged]),
        allowed: &[AllowedKind::NewFileHeader],
        must_mention: Some("expected mod child;"),
    },
    Case {
        kind: EditKind::WrongFormPlainInTests, name: "plain-decl-in-tests-root",
        base: &[("tests/foo.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[test]
fn works() {
    assert!(true);
}

#[test]
fn stays() {
    assert!(true);
}
"#)],
        head: &[
            ("tests/foo.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

#[test]
fn stays() {
    assert!(true);
}
"#),
            ("tests/foo/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: tests/foo.rs
#[test]
fn works() {
    assert!(true);
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::EnvelopeChanged, ViolationKind::WrongDeclForm]),
        allowed: &[AllowedKind::NewFileHeader],
        must_mention: Some("#[path"),
    },
    Case {
        kind: EditKind::WrongFormStem, name: "decl-name-differs-from-stem",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "parent/child.rs"]
mod kid;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        // The loader is modeled: the `#[path]` value resolves to the
        // tied file, but its stem is not the declared name.
        path_loaded: &["src/parent.rs"], expect: Expect::Violations(&[ViolationKind::WrongDeclForm, ViolationKind::EnvelopeChanged]),
        allowed: &[AllowedKind::NewFileHeader],
        must_mention: Some("resolving to"),
    },
    Case {
        kind: EditKind::CommentDroppedSafety, name: "dropped-safety-comment",
        base: &[("src/parent.rs", "pub fn f() -> u32 {\n    // SAFETY: the answer is stable.\n    1\n}\n")],
        head: &[("src/parent.rs", "pub fn f() -> u32 {\n    1\n}\n")],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::CommentLost]),
        allowed: &[],
        must_mention: Some("SAFETY"),
    },
    Case {
        kind: EditKind::CommentBlockEdited, name: "edited-block-comment",
        base: &[("src/parent.rs", "/* multi\n   line */\npub fn f() -> u32 {\n    1\n}\n")],
        head: &[("src/parent.rs", "/* multi\n   LINE */\npub fn f() -> u32 {\n    1\n}\n")],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::CommentLost, ViolationKind::CommentLost]),
        allowed: &[],
        must_mention: Some("LINE"),
    },
    Case {
        kind: EditKind::CommentGained, name: "added-comment",
        base: &[("src/parent.rs", "pub fn f() -> u32 {\n    1\n}\n")],
        head: &[("src/parent.rs", "// A new note.\npub fn f() -> u32 {\n    1\n}\n")],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::CommentLost]),
        allowed: &[],
        must_mention: Some("gained"),
    },
    Case {
        kind: EditKind::EmptyImplDropped, name: "empty-impl-dropped",
        base: &[("src/parent.rs", "pub struct S;\n\npub trait Marker {}\n\nimpl Marker for S {}\n")],
        head: &[("src/parent.rs", "pub struct S;\n\npub trait Marker {}\n")],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::Missing]),
        allowed: &[],
        must_mention: Some("Marker"),
    },
    Case {
        kind: EditKind::TraitBoundChanged, name: "trait-bound-changed",
        base: &[("src/parent.rs", "pub trait T: Clone {\n    fn f(&self);\n}\n")],
        head: &[("src/parent.rs", "pub trait T {\n    fn f(&self);\n}\n")],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::EnvelopeChanged]),
        allowed: &[],
        must_mention: Some("T::f"),
    },
    Case {
        kind: EditKind::ExternAbiChanged, name: "extern-abi-changed",
        base: &[("src/parent.rs", "unsafe extern \"C\" {\n    fn foreign(input: u32) -> u32;\n}\n")],
        head: &[("src/parent.rs", "unsafe extern \"system\" {\n    fn foreign(input: u32) -> u32;\n}\n")],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::EnvelopeChanged]),
        allowed: &[],
        must_mention: Some("foreign"),
    },
    Case {
        kind: EditKind::RefusalInlineInnerAttr, name: "inline-mod-inner-attrs-refused",
        base: &[("src/parent.rs", "mod m {\n    #![doc = \"inner\"]\n\n    pub fn f() -> u32 {\n        1\n    }\n}\n")],
        head: &[("src/parent.rs", "mod m {\n    #![doc = \"inner\"]\n\n    pub fn f() -> u32 {\n        1\n    }\n}\n")],
        path_loaded: &[], expect: Expect::Refusal("inline module inner attributes"),
        allowed: &[],
        must_mention: None,
    },
    Case {
        kind: EditKind::RefusalMalformedPath, name: "non-string-path-refused",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = 42]
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
"#),
        ],
        // The position walk refuses with the precise value kind
        // (`malformed #[path] (non-string)`).
        path_loaded: &[], expect: Expect::Refusal("#[path]"),
        allowed: &[],
        must_mention: None,
    },
    Case {
        kind: EditKind::RefusalEmptyPath, name: "empty-path-refused",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = ""]
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
"#),
        ],
        // The position walk refuses with the precise value kind
        // (`malformed #[path] (empty)`).
        path_loaded: &[], expect: Expect::Refusal("#[path]"),
        allowed: &[],
        must_mention: None,
    },
    Case {
        kind: EditKind::RefusalDupPath, name: "duplicated-path-refused",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "parent/child.rs"]
#[path = "parent/child.rs"]
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
"#),
        ],
        // The position walk refuses with the precise value kind
        // (`duplicated #[path]`).
        path_loaded: &[], expect: Expect::Refusal("#[path]"),
        allowed: &[],
        must_mention: None,
    },
    Case {
        kind: EditKind::ErrorParse, name: "parse-error",
        base: &[("src/parent.rs", "pub fn f() -> u32 {\n    1\n}\n")],
        head: &[("src/parent.rs", "pub fn f() -> u32 {\n    1\n")],
        path_loaded: &[], expect: Expect::Error("parse error"),
        allowed: &[],
        must_mention: None,
    },
    Case {
        kind: EditKind::ErrorEmpty, name: "empty-file-sets",
        base: &[],
        head: &[],
        path_loaded: &[], expect: Expect::Error("no .rs files"),
        allowed: &[],
        must_mention: None,
    },
    Case {
        kind: EditKind::RootUseStays, name: "root-use-stays-child-gains-facade",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
use super::*;

fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

use super::*;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
use super::*;

fn helper() -> u32 {
    1
}
"#),
        ],
        // Round 3: a `use super::*;` already present in the recipe root
        // makes the child's facade-shaped line provenance-unprovable.
        path_loaded: &[], expect: Expect::Refusal("use super::*"),
        allowed: &[],
        must_mention: None,
    },
    Case {
        kind: EditKind::MacroDefTestsOut, name: "macro-def-moves-with-whole-module",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn top() -> u32 {
    2
}

#[cfg(test)]
mod tests {
    macro_rules! check {
        () => {
            assert!(true);
        };
    }

    #[test]
    fn counts() {
        check!();
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn top() -> u32 {
    2
}

#[cfg(test)]
mod tests;
"#),
            ("src/parent/tests.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
macro_rules! check {
    () => {
        assert!(true);
    };
}

#[test]
fn counts() {
    check!();
}
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("macro textual scope"),
        allowed: &[AllowedKind::TestsOut, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    Case {
        kind: EditKind::PinnedTestsOut, name: "pinned-item-in-tests-out",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn top() -> u32 {
    2
}

#[cfg(test)]
mod tests {
    #[test]
    fn who() {
        let _ = module_path!();
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn top() -> u32 {
    2
}

#[cfg(test)]
mod tests;
"#),
            ("src/parent/tests.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
#[test]
fn who() {
    let _ = module_path!();
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::PinnedMoved]),
        allowed: &[AllowedKind::TestsOut, AllowedKind::NewFileHeader],
        must_mention: Some("module_path"),
    },
    Case {
        kind: EditKind::InnerSpdxHeaders, name: "inner-doc-spdx-headers",
        base: &[("src/parent.rs", r#"//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Module docs stay in the root.
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Module docs stay in the root.
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    Case {
        kind: EditKind::MiscKindsMove, name: "extern-crate-and-trait-alias-move",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
extern crate foo;

pub trait Alias = Clone;

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub use self::child::*;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
extern crate foo;

pub trait Alias = Clone;
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Facade],
        must_mention: None,
    },
    Case {
        kind: EditKind::DeletedFile, name: "deleted-file",
        base: &[("src/parent.rs", "pub fn f() -> u32 {\n    1\n}\n\npub fn g() -> u32 {\n    2\n}\n")],
        head: &[],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::Missing, ViolationKind::Missing]),
        allowed: &[],
        must_mention: Some("fn f"),
    },
    Case {
        kind: EditKind::AddedFile, name: "added-untied-file",
        base: &[],
        head: &[("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/other.rs
fn helper() -> u32 {
    1
}
"#)],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::HeaderInvalid, ViolationKind::Added]),
        allowed: &[],
        must_mention: Some("src/other.rs"),
    },
    Case {
        kind: EditKind::HeaderSpdxLine1Differs, name: "second-spdx-line-differs",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Someone Else <else@example.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::HeaderInvalid]),
        allowed: &[AllowedKind::RecipeModule],
        must_mention: Some("SPDX"),
    },
    Case {
        kind: EditKind::DeclRetargeted, name: "decl-retargeted-to-existing-file",
        base: &[
            ("src/a.rs", "mod sub;\n\npub fn a() -> u32 {\n    1\n}\n"),
            ("src/other.rs", "pub fn o() -> u32 {\n    0\n}\n"),
        ],
        head: &[
            ("src/a.rs", "#[path = \"other.rs\"]\nmod sub;\n\npub fn a() -> u32 {\n    1\n}\n"),
            ("src/other.rs", "pub fn o() -> u32 {\n    0\n}\n"),
        ],
        // The loader is modeled: retargeting a declaration onto an
        // existing file is a module-structure change.
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::ModChanged]),
        allowed: &[],
        must_mention: None,
    },
    Case {
        kind: EditKind::DeclNameCollidesWithFn, name: "decl-name-collides-with-fn",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn child() -> u32 {
    0
}

fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn child() -> u32 {
    0
}

mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    Case {
        kind: EditKind::InlineNameCollidesWithFn, name: "inline-name-collides-with-fn",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn tests() -> u32 {
    0
}

mod tests {
    fn f() -> u32 {
        1
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn tests() -> u32 {
    0
}

mod tests;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/tests.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn f() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::TestsOut, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    Case {
        kind: EditKind::DoubleTestsOut, name: "two-inline-modules-extracted",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn top() -> u32 {
    2
}

mod a {
    fn f() -> u32 {
        1
    }
}

mod b {
    fn g() -> u32 {
        3
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn top() -> u32 {
    2
}

mod a;

mod b;
"#),
            ("src/parent/a.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn f() -> u32 {
    1
}
"#),
            ("src/parent/b.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn g() -> u32 {
    3
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::TestsOut, AllowedKind::TestsOut, AllowedKind::NewFileHeader, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    Case {
        kind: EditKind::TestsOutWrongModule, name: "tests-out-takes-foreign-item",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn top() -> u32 {
    2
}

mod a {
    fn f() -> u32 {
        1
    }
}

mod b {
    fn g() -> u32 {
        3
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn top() -> u32 {
    2
}

mod a;

mod b {
}
"#),
            ("src/parent/a.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn f() -> u32 {
    1
}

fn g() -> u32 {
    3
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::EnvelopeChanged]),
        allowed: &[AllowedKind::TestsOut, AllowedKind::NewFileHeader],
        must_mention: Some("fn g"),
    },
    Case {
        kind: EditKind::TestsOutEnvelopeChanged, name: "tests-out-envelope-differs",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn top() -> u32 {
    2
}

mod tests {
    fn f() -> u32 {
        1
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn top() -> u32 {
    2
}

#[cfg(test)]
mod tests;
"#),
            ("src/parent/tests.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn f() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::EnvelopeChanged, ViolationKind::Missing, ViolationKind::ModChanged]),
        allowed: &[AllowedKind::NewFileHeader],
        must_mention: Some("differs from the inline"),
    },
    Case {
        kind: EditKind::MacroDefEnvelopeSameFile, name: "macro-def-moves-inline-modules",
        base: &[("src/parent.rs", "mod one {\n    macro_rules! foo {\n        () => {\n            1\n        };\n    }\n}\n\nmod two {}\n")],
        head: &[("src/parent.rs", "mod one {}\n\nmod two {\n    macro_rules! foo {\n        () => {\n            1\n        };\n    }\n}\n")],
        path_loaded: &[], expect: Expect::Refusal("macro textual scope"),
        allowed: &[],
        must_mention: None,
    },
    Case {
        kind: EditKind::MatchedTwinNotReused, name: "matched-twin-not-reused",
        base: &[("src/parent.rs", "mod one {\n    pub fn f() -> u32 {\n        1\n    }\n}\n\nmod two {\n    pub fn f() -> u32 {\n        2\n    }\n}\n")],
        head: &[("src/parent.rs", "mod one {\n    pub fn f() -> u32 {\n        1\n    }\n}\n\nmod two {}\n")],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::Missing]),
        allowed: &[],
        must_mention: Some("fn f"),
    },
    Case {
        kind: EditKind::TwinPrefersSameFile, name: "twin-prefers-same-file",
        base: &[
            ("src/a.rs", "pub fn f() -> u32 {\n    1\n}\n"),
            ("src/b.rs", "pub fn other() -> u32 {\n    0\n}\n"),
        ],
        // Head files list the cross-file twin first: pairing must still
        // prefer the same-file twin, pinned by its site.
        head: &[
            ("src/b.rs", "pub fn other() -> u32 {\n    0\n}\n\npub fn f() -> u32 {\n    1\n}\n"),
            ("src/a.rs", "pub fn f() -> u32 {\n    2\n}\n"),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::Added, ViolationKind::ChangedTokens]),
        allowed: &[],
        must_mention: Some("-> src/a.rs:1"),
    },
    Case {
        kind: EditKind::NewImplHeaderUnknown, name: "new-impl-header-not-in-base",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub struct S;

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub struct S;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
impl S {}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::Added]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("inherent S"),
    },
    Case {
        kind: EditKind::UseMovedToChild, name: "use-moved-to-child",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
use std::fmt;

fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
use std::fmt;

fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::UseChanged]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("non-facade"),
    },
    Case {
        kind: EditKind::ChildGlobUse, name: "glob-use-in-child",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
use std::*;

fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::UseChanged]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("not the facade"),
    },
    Case {
        kind: EditKind::ChildPubFacade, name: "pub-facade-in-child",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub use super::*;

fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::UseChanged]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("not the facade"),
    },
    Case {
        kind: EditKind::RootOtherGroupUse, name: "group-use-from-elsewhere",
        base: &[("src/parent.rs", "pub fn f() -> u32 {\n    1\n}\n")],
        head: &[("src/parent.rs", "use foo::{a};\n\npub fn f() -> u32 {\n    1\n}\n")],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::UseChanged]),
        allowed: &[],
        must_mention: Some("foo"),
    },
    Case {
        kind: EditKind::RootPubNamedImport, name: "pub-named-import-in-root",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub use self::child::helper;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::UseChanged]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("does not match helper"),
    },
    Case {
        kind: EditKind::RootPubSuperImport, name: "pub-super-import-in-root",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub use super::{top};

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::UseChanged]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("not the helper form"),
    },
    Case {
        kind: EditKind::ReexportUnknownChild, name: "re-export-of-unknown-child",
        base: &[("src/parent.rs", "pub fn f() -> u32 {\n    1\n}\n")],
        head: &[("src/parent.rs", "use self::ghost::*;\n\npub fn f() -> u32 {\n    1\n}\n")],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::UseChanged]),
        allowed: &[],
        must_mention: Some("unknown child"),
    },
    Case {
        kind: EditKind::ReexportWrongChild, name: "re-export-of-wrong-child",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod kid;

use self::other::*;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/kid.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::UseChanged]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("unknown child"),
    },
    Case {
        kind: EditKind::MissedDeclWithSibling, name: "missed-decl-with-valid-sibling",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn fa() -> u32 {
    1
}

fn fb() -> u32 {
    2
}

pub fn top() -> u32 {
    3
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "parent/a.rs"]
mod a;

mod b;

pub fn top() -> u32 {
    3
}
"#),
            ("src/parent/a.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn fa() -> u32 {
    1
}
"#),
            ("src/parent/b.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn fb() -> u32 {
    2
}
"#),
        ],
        // The loader is modeled: the `#[path]` sibling validates
        // while the plain declaration in a path-loaded root misses
        // beside the root and leaves its child undeclared.
        path_loaded: &["src/parent.rs"], expect: Expect::Violations(&[ViolationKind::WrongDeclForm, ViolationKind::EnvelopeChanged, ViolationKind::ModChanged]),
        allowed: &[AllowedKind::NewFileHeader, AllowedKind::NewFileHeader, AllowedKind::RecipeModule],
        must_mention: None,
    },
    Case {
        kind: EditKind::PreexistingDeclForNewFile, name: "preexisting-decl-for-new-file",
        base: &[
            ("src/other.rs", "pub fn o() -> u32 {\n    0\n}\n"),
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod kid;

fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#),
        ],
        head: &[
            ("src/other.rs", "pub fn o() -> u32 {\n    0\n}\n"),
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod kid;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/kid.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::EnvelopeChanged, ViolationKind::ModChanged]),
        allowed: &[AllowedKind::NewFileHeader],
        must_mention: Some("helper"),
    },
    Case {
        kind: EditKind::CratesSrcFileUsesPlainDecl, name: "crates-src-file-uses-plain-decl",
        base: &[("crates/foo/src/bar.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("crates/foo/src/bar.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("crates/foo/src/bar/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/foo/src/bar.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    Case {
        kind: EditKind::CratesTestsRootUsesPath, name: "crates-tests-root-uses-path",
        base: &[("crates/discover/tests/cli.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("crates/discover/tests/cli.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "cli/child.rs"]
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("crates/discover/tests/cli/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/discover/tests/cli.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        // The loader is modeled: the `#[path]` form a tests root
        // requires validates like the plain form elsewhere.
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    Case {
        kind: EditKind::IdenticalFnsAcrossFiles, name: "identical-fns-across-files",
        base: &[
            ("src/a.rs", "pub fn f() -> u32 {\n    1\n}\n"),
            ("src/b.rs", "pub fn f() -> u32 {\n    1\n}\n"),
        ],
        head: &[
            ("src/a.rs", "pub fn f() -> u32 {\n    1\n}\n"),
            ("src/b.rs", "pub fn f() -> u32 {\n    1\n}\n"),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[],
        must_mention: None,
    },
    Case {
        kind: EditKind::RootLine0NotSpdx, name: "root-first-line-not-spdx",
        base: &[("src/parent.rs", "// just a comment\n// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\nfn helper() -> u32 {\n    1\n}\n\npub fn top() -> u32 {\n    2\n}\n")],
        head: &[
            ("src/parent.rs", "// just a comment\n// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\nmod child;\n\npub fn top() -> u32 {\n    2\n}\n"),
            ("src/parent/child.rs", "// just a comment\n// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\n//! split-from: src/parent.rs\nfn helper() -> u32 {\n    1\n}\n"),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::HeaderInvalid]),
        allowed: &[AllowedKind::RecipeModule],
        must_mention: Some("SPDX"),
    },
    Case {
        kind: EditKind::RootLine1NotSpdx, name: "root-second-line-not-spdx",
        base: &[("src/parent.rs", "// SPDX-License-Identifier: GPL-3.0-or-later\n// just a comment\nfn helper() -> u32 {\n    1\n}\n\npub fn top() -> u32 {\n    2\n}\n")],
        head: &[
            ("src/parent.rs", "// SPDX-License-Identifier: GPL-3.0-or-later\n// just a comment\nmod child;\n\npub fn top() -> u32 {\n    2\n}\n"),
            ("src/parent/child.rs", "// SPDX-License-Identifier: GPL-3.0-or-later\n// just a comment\n//! split-from: src/parent.rs\nfn helper() -> u32 {\n    1\n}\n"),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::HeaderInvalid]),
        allowed: &[AllowedKind::RecipeModule],
        must_mention: Some("SPDX"),
    },
    Case {
        kind: EditKind::DeclGainsPathAttr, name: "decl-gains-path-attr-for-new-file",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod kid;

fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "parent/kid.rs"]
mod kid;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/kid.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        // The loader is modeled: the retargeted declaration resolves
        // to the tied child, but an ordinary root requires plain form,
        // and the base plain declaration has no twin.
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::WrongDeclForm, ViolationKind::EnvelopeChanged, ViolationKind::Missing]),
        allowed: &[AllowedKind::NewFileHeader],
        must_mention: None,
    },
    Case {
        kind: EditKind::DuplicateDecls, name: "duplicate-declarations",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod kid;

mod kid;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/kid.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::ModChanged]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("duplicate declaration"),
    },
    Case {
        kind: EditKind::DuplicateDecls, name: "duplicate-decl-retargeted-second",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod kid;

#[path = "kid2.rs"]
mod kid;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/kid.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
            ("src/parent/kid2.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
"#),
        ],
        // Same name, different targets: the second declaration dies at
        // the duplicate gate (leaving its child unnamed), not at the
        // named-child or form gates (Q147).
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::ModChanged, ViolationKind::ModChanged]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::NewFileHeader],
        must_mention: Some("duplicate declaration"),
    },
    Case {
        kind: EditKind::DroppedItemInInlineMod, name: "dropped-item-in-inline-mod",
        base: &[("src/parent.rs", "mod m {\n    pub fn f() -> u32 {\n        1\n    }\n    pub fn g() -> u32 {\n        2\n    }\n}\n")],
        head: &[("src/parent.rs", "mod m {\n    pub fn f() -> u32 {\n        1\n    }\n}\n")],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::Missing]),
        allowed: &[],
        must_mention: Some("[in mod m]"),
    },
    Case {
        kind: EditKind::AssocMacroMoves, name: "assoc-macro-moves",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub struct S;

impl S {
    my_macro!(x);
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub struct S;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
impl S {
    my_macro!(x);
}
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("without an import"),
        allowed: &[],
        must_mention: None,
    },
    Case {
        kind: EditKind::TraitMacroMoves, name: "trait-macro-moves",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub trait T {
    my_macro!(x);
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub use self::child::*;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub trait T {
    my_macro!(x);
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Facade],
        must_mention: None,
    },
    Case {
        kind: EditKind::ExternStaticsMove, name: "extern-statics-move",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
unsafe extern "C" {
    static FOO: u32;
    type Bar;
    my_macro!(x);
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
unsafe extern "C" {
    static FOO: u32;
    type Bar;
    my_macro!(x);
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    Case {
        kind: EditKind::EnumUnionFieldVisAllowed, name: "enum-union-field-vis-allowed",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub enum E {
    V { x: u32 },
}

pub union U {
    x: u32,
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub use self::child::*;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub enum E {
    V { pub(super) x: u32 },
}

pub union U {
    pub(super) x: u32,
}
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("enum variant field"),
        allowed: &[],
        must_mention: None,
    },
    // Union twin of the enum case above: field visibility on union
    // fields is legal, so the Private-to-Super transition still
    // grants while the enum shape refuses.
    Case {
        kind: EditKind::EnumUnionFieldVisAllowed, name: "union-field-vis-transition-proves",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub union U {
    x: u32,
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub use self::child::*;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub union U {
    pub(super) x: u32,
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Facade, AllowedKind::Visibility],
        must_mention: None,
    },
    Case {
        kind: EditKind::UnionFieldVisForbidden, name: "union-field-vis-forbidden",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub union U {
    x: u32,
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub use self::child::*;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub union U {
    pub x: u32,
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::VisibilityWidened]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Facade],
        must_mention: Some("U"),
    },
    Case {
        kind: EditKind::EmptyExternDropped, name: "empty-extern-dropped",
        base: &[("src/parent.rs", "unsafe extern \"C\" {}\n\npub fn f() -> u32 {\n    1\n}\n")],
        head: &[("src/parent.rs", "pub fn f() -> u32 {\n    1\n}\n")],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::Missing]),
        allowed: &[],
        must_mention: Some("extern C"),
    },
    Case {
        kind: EditKind::ChangedEnumBody, name: "enum-body-changed",
        base: &[("src/parent.rs", "pub enum E {\n    V,\n}\n")],
        head: &[("src/parent.rs", "pub enum E {\n    W,\n}\n")],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::ChangedTokens]),
        allowed: &[],
        must_mention: Some(" E "),
    },
    Case {
        kind: EditKind::ChangedUnionBody, name: "union-body-changed",
        base: &[("src/parent.rs", "pub union U {\n    x: u32,\n}\n")],
        head: &[("src/parent.rs", "pub union U {\n    y: u32,\n}\n")],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::ChangedTokens]),
        allowed: &[],
        must_mention: Some(" U "),
    },
    Case {
        kind: EditKind::NestedDeclUnchanged, name: "nested-decl-unchanged",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod existing {
    mod sub;
}

fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod existing {
    mod sub;
}

mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    Case {
        kind: EditKind::NestedInlineEmpty, name: "nested-inline-empty",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod outer {
    mod inner {}
}

fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod outer {
    mod inner {}
}

mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    Case {
        kind: EditKind::IncludeR16WithUnrelatedManifest, name: "r16-include-with-unrelated-manifest",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn data() -> &'static str {
    let _manifest = env!("CARGO_MANIFEST_DIR");
    include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/data/x.txt"))
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn data() -> &'static str {
    let _manifest = env!("CARGO_MANIFEST_DIR");
    include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/data/x.txt"))
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    Case {
        kind: EditKind::VisSuperToPubInNested, name: "vis-pub-super-to-exact-nested-path",
        base: &[
            ("src/lib.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod engine;
"#),
            ("src/engine.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod parent;
"#),
            ("src/engine/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub(super) fn secret() -> u32 {
    7
}

pub fn top() -> u32 {
    2
}
"#),
        ],
        head: &[
            ("src/lib.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod engine;
"#),
            ("src/engine.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod parent;
"#),
            ("src/engine/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub(in crate::engine) use self::child::*;

pub fn top() -> u32 {
    2
}
"#),
            ("src/engine/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/engine/parent.rs
pub(in crate::engine) fn secret() -> u32 {
    7
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Visibility, AllowedKind::Facade],
        must_mention: None,
    },
    Case {
        kind: EditKind::AbsoluteIncludeMoves, name: "absolute-include-moves",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn data() -> &'static str {
    include_str!("/abs/x.txt")
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn data() -> &'static str {
    include_str!("/abs/x.txt")
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    Case {
        kind: EditKind::MacroOrderDifferentNames, name: "macro-order-different-names",
        base: &[("src/a.rs", "foo!();\nbar!();\n")],
        head: &[("src/a.rs", "bar!();\nfoo!();\n")],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[],
        must_mention: None,
    },
    Case {
        kind: EditKind::DoubleInlineSameName, name: "root-and-nested-inline-share-name",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod outer {
    pub mod tests {}
}

mod tests {
    fn f() -> u32 {
        1
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod outer {
    pub mod tests {}
}

mod tests;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/tests.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn f() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::TestsOut, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    Case {
        kind: EditKind::RefusalMacroShadowMove, name: "macro-shadow-move-to-child",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
macro_rules! value {
    () => {
        1
    };
}

fn helper() -> u32 {
    value!()
}

macro_rules! value {
    () => {
        2
    };
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
macro_rules! value {
    () => {
        1
    };
}

mod child;

macro_rules! value {
    () => {
        2
    };
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    value!()
}
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("macro textual scope"),
        allowed: &[],
        must_mention: None,
    },
    Case {
        kind: EditKind::RefusalMacroShadowReorder, name: "macro-shadow-reorder",
        base: &[("src/a.rs", "macro_rules! value {\n    () => {\n        1\n    };\n}\n\nfn helper() -> u32 {\n    value!()\n}\n\nmacro_rules! value {\n    () => {\n        2\n    };\n}\n")],
        head: &[("src/a.rs", "macro_rules! value {\n    () => {\n        1\n    };\n}\n\nmacro_rules! value {\n    () => {\n        2\n    };\n}\n\nfn helper() -> u32 {\n    value!()\n}\n")],
        path_loaded: &[], expect: Expect::Refusal("macro textual scope"),
        allowed: &[],
        must_mention: None,
    },
    Case {
        kind: EditKind::RefusalMacroDefInSplit, name: "macro-def-moved-to-child-refused",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
macro_rules! foo {
    () => {
        1
    };
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
macro_rules! foo {
    () => {
        1
    };
}
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("macro textual scope"),
        allowed: &[],
        must_mention: None,
    },
    Case {
        kind: EditKind::RefusalMacroDefStaysInRoot, name: "macro-def-stays-in-split-root",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
macro_rules! foo {
    () => {
        1
    };
}

fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
macro_rules! foo {
    () => {
        1
    };
}

mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("macro textual scope"),
        allowed: &[],
        must_mention: None,
    },
    Case {
        kind: EditKind::RefusalVisPubInUnprovable, name: "vis-pub-in-unprovable-parent",
        base: &[("src/engine/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub(super) fn secret() -> u32 {
    7
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/engine/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "parent/child.rs"]
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/engine/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/engine/parent.rs
pub(in crate::engine) fn secret() -> u32 {
    7
}
"#),
        ],
        // The loader is modeled: the `#[path]` declaration validates
        // and the parent proof runs, refusing on the unprovable
        // `#[path]`-loaded parent.
        path_loaded: &["src/engine/parent.rs"], expect: Expect::Refusal("cannot prove the parent module"),
        allowed: &[],
        must_mention: None,
    },
    // A `#[path]`-loaded ANCESTOR renames the module path: the
    // filename proof of the parent module is unprovable, so the
    // `pub(super)`-to-`pub(in …)` widening refuses (savant 4). The
    // root itself is ordinary here; only `src/engine.rs` is loaded.
    Case {
        kind: EditKind::RefusalVisPubInUnprovable, name: "vis-pub-in-loaded-ancestor-refused",
        base: &[
            ("src/lib.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "engine.rs"]
mod engine;
"#),
            ("src/engine.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "engine/parent.rs"]
mod parent;

pub fn top() -> u32 {
    2
}
"#),
            ("src/engine/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub(super) fn secret() -> u32 {
    7
}

pub fn top() -> u32 {
    2
}
"#),
        ],
        head: &[
            ("src/lib.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "engine.rs"]
mod engine;
"#),
            ("src/engine.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "engine/parent.rs"]
mod parent;

pub fn top() -> u32 {
    2
}
"#),
            ("src/engine/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "parent/child.rs"]
mod child;

pub(in crate::engine) use self::child::*;

pub fn top() -> u32 {
    2
}
"#),
            ("src/engine/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/engine/parent.rs
use super::*;

pub(in crate::engine) fn secret() -> u32 {
    7
}
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("cannot prove the parent module"),
        allowed: &[],
        must_mention: None,
    },
    Case {
        kind: EditKind::ForwardMultilinePathDecl, name: "forward-multiline-path-decl",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path =
    "parent/child.rs"]
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        // The loader is modeled: the multiline `#[path]` form a
        // path-loaded root requires validates like the plain form.
        path_loaded: &["src/parent.rs"], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    Case {
        kind: EditKind::DeclInsideInlineModule, name: "decl-inside-inline-module",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod existing {}

fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod existing {
    mod child;
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::EnvelopeChanged, ViolationKind::ModChanged, ViolationKind::ModChanged]),
        allowed: &[AllowedKind::NewFileHeader],
        must_mention: Some("not declared by its root"),
    },
    Case {
        kind: EditKind::NestedDeclNew, name: "nested-decl-new",
        base: &[("src/a.rs", "mod existing {}\n")],
        head: &[("src/a.rs", "mod existing {\n    mod sub;\n}\n")],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::ModChanged]),
        allowed: &[],
        must_mention: Some("mod sub"),
    },
    Case {
        kind: EditKind::IncludeManifestBypass, name: "include-pin-manifest-string-bypass",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn data() -> &'static str {
    let _manifest = env!("CARGO_MANIFEST_DIR");
    include_str!("../data/x.txt")
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn data() -> &'static str {
    let _manifest = env!("CARGO_MANIFEST_DIR");
    include_str!("../data/x.txt")
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::PinnedMoved]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("data/x.txt"),
    },
    Case {
        kind: EditKind::IncludeMixedR16AndRelative, name: "include-mixed-r16-and-relative",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn data() -> &'static str {
    let _ = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/data/x.txt"));
    include_bytes!("y.bin")
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn data() -> &'static str {
    let _ = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/data/x.txt"));
    include_bytes!("y.bin")
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::PinnedMoved]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("src/y.bin"),
    },
    Case {
        kind: EditKind::IncludeBareManifestConcat, name: "include-bare-manifest-concat",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn data() -> &'static str {
    include_str!(concat!(env!("CARGO_MANIFEST_DIR")))
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn data() -> &'static str {
    include_str!(concat!(env!("CARGO_MANIFEST_DIR")))
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::PinnedMoved]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("(non-literal)"),
    },
    Case {
        kind: EditKind::VisPubInWrongPath, name: "pub-in-crate-for-nested-root",
        base: &[
            ("src/lib.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod engine;
"#),
            ("src/engine.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod parent;
"#),
            ("src/engine/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub(super) fn secret() -> u32 {
    7
}

pub fn top() -> u32 {
    2
}
"#),
        ],
        head: &[
            ("src/lib.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod engine;
"#),
            ("src/engine.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod parent;
"#),
            ("src/engine/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub(in crate) use self::child::*;

pub fn top() -> u32 {
    2
}
"#),
            ("src/engine/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/engine/parent.rs
pub(in crate) fn secret() -> u32 {
    7
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::VisibilityWidened]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Facade],
        must_mention: Some("pub(in crate)"),
    },
    Case {
        kind: EditKind::VisPubInNarrower, name: "vis-pub-in-narrower-path",
        base: &[
            ("src/lib.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod engine;
"#),
            ("src/engine.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod parent;
"#),
            ("src/engine/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub(super) fn secret() -> u32 {
    7
}

pub fn top() -> u32 {
    2
}
"#),
        ],
        head: &[
            ("src/lib.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod engine;
"#),
            ("src/engine.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod parent;
"#),
            ("src/engine/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub(in crate::engine::parent) use self::child::*;

pub fn top() -> u32 {
    2
}
"#),
            ("src/engine/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/engine/parent.rs
pub(in crate::engine::parent) fn secret() -> u32 {
    7
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::VisibilityWidened]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Facade],
        must_mention: Some("crate :: engine :: parent"),
    },
    Case {
        kind: EditKind::VisPubInTestsRoot, name: "vis-pub-in-tests-root",
        base: &[("tests/foo.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub(super) fn secret() -> u32 {
    7
}

#[test]
fn stays() {
    assert!(true);
}
"#)],
        head: &[
            ("tests/foo.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "foo/child.rs"]
mod child;

pub(in crate) use self::child::*;

#[test]
fn stays() {
    assert!(true);
}
"#),
            ("tests/foo/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: tests/foo.rs
pub(in crate) fn secret() -> u32 {
    7
}
"#),
        ],
        // The loader is modeled: the `#[path]` declaration validates
        // and the facade matches, but a tests root has no parent
        // module, so the `pub(super)` widening is rejected.
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::VisibilityWidened]),
        allowed: &[AllowedKind::NewFileHeader, AllowedKind::RecipeModule, AllowedKind::Facade],
        must_mention: Some("pub(super) -> pub(in crate)"),
    },
    Case {
        kind: EditKind::CommentAfterRawHashes, name: "raw-hash-comment-edit",
        base: &[("src/a.rs", "foo!(r#\"a\"##); // safety\n")],
        head: &[("src/a.rs", "foo!(r#\"a\"##); // edited\n")],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::CommentLost, ViolationKind::CommentLost]),
        allowed: &[],
        must_mention: Some("safety"),
    },
    Case {
        kind: EditKind::NestedTestChildExplicitPath, name: "nested-test-child-explicit-path",
        base: &[("tests/foo.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[test]
fn works() {
    assert!(true);
}

#[test]
fn stays() {
    assert!(true);
}
"#)],
        head: &[
            ("tests/foo.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "foo/nested/child.rs"]
mod child;

#[test]
fn stays() {
    assert!(true);
}
"#),
            ("tests/foo/nested/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: tests/foo.rs
#[test]
fn works() {
    assert!(true);
}
"#),
        ],
        // The loader is modeled: the nested target is outside the
        // root's flat child directory and off the stem.
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::HeaderInvalid, ViolationKind::WrongDeclForm, ViolationKind::EnvelopeChanged]),
        allowed: &[],
        must_mention: None,
    },
    Case {
        kind: EditKind::DeclPathWithDotDot, name: "decl-path-with-dot-dot",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "../other/child.rs"]
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        // The loader is modeled: the `..` target resolves away from
        // the tied child, which stays undeclared.
        path_loaded: &["src/parent.rs"], expect: Expect::Violations(&[ViolationKind::WrongDeclForm, ViolationKind::EnvelopeChanged, ViolationKind::ModChanged]),
        allowed: &[AllowedKind::NewFileHeader],
        must_mention: None,
    },
    Case {
        kind: EditKind::HelperUseUnrelatedFile, name: "helper-use-in-unrelated-file",
        base: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    super::top()
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/other.rs", "fn solo() -> u32 {\n    0\n}\n"),
        ],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    super::top()
}
"#),
            ("src/other.rs", "use super::{top};\n\nfn solo() -> u32 {\n    0\n}\n"),
        ],
        // Round 3: any `super` in a recipe-moved item refuses, even
        // when the helper import it would prove sits elsewhere.
        path_loaded: &[], expect: Expect::Refusal("super path"),
        allowed: &[],
        must_mention: None,
    },
    Case {
        kind: EditKind::DuplicateChildFacade, name: "duplicate-child-facade",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
use super::*;

use super::*;

fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::UseChanged]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Facade],
        must_mention: Some("duplicate facade line"),
    },
    Case {
        kind: EditKind::DuplicateRootReexport, name: "duplicate-root-reexport",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

use self::child::*;

use self::child::*;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
use super::*;

fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::UseChanged]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Facade, AllowedKind::Facade],
        must_mention: Some("duplicate facade re-export"),
    },
    Case {
        kind: EditKind::HelperNameNotNeeded, name: "helper-name-not-needed",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

use super::{ghost};

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
use super::*;

fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::UseChanged]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Facade],
        must_mention: Some("unused by moved bodies"),
    },
    Case {
        kind: EditKind::HelperNameNotNeeded, name: "helper-super-group-non-name-member",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

use super::{top, other::deep};

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        // A super-group with a path member is not a helper import
        // (Q193; the needle distinguishes it from the unproven-names
        // backstop).
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::UseChanged]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("non-name member in super group"),
    },
    Case {
        kind: EditKind::HelperNameNotNeeded, name: "helper-super-group-empty",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

use super::{};

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        // An empty super-group proves nothing (Q194).
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::UseChanged]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("empty use group"),
    },
    Case {
        kind: EditKind::HelperNameNotNeeded, name: "helper-super-group-outside-split-root",
        base: &[("src/other.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[("src/other.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
use super::{top};

fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        // A super-group outside a split root is not a helper import
        // (Q195; the needle distinguishes it from the unproven-names
        // backstop).
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::UseChanged]),
        allowed: &[],
        must_mention: Some("helper import outside a split root"),
    },
    Case {
        kind: EditKind::DuplicateHelperSuper, name: "duplicate-helper-super",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    super::top()
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

use super::{top};

use super::{top};

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
use super::*;

fn helper() -> u32 {
    super::top()
}
"#),
        ],
        // Round 3: any `super` in a recipe-moved item refuses before
        // helper-import duplication is diagnosed.
        path_loaded: &[], expect: Expect::Refusal("super path"),
        allowed: &[],
        must_mention: None,
    },
    Case {
        kind: EditKind::CfgAttrDeclRejected, name: "cfg-attr-decl-rejected",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[cfg_attr(unix, path = "parent/child.rs")]
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::EnvelopeChanged, ViolationKind::ModChanged]),
        allowed: &[AllowedKind::NewFileHeader],
        must_mention: Some("other than #[path]"),
    },
    // A `cfg_attr`-carried `#[path]` on an extraction refuses: the
    // file is one file, but the declaration names it only under an
    // unproven cfg (savant 3). The pairing branch must consult the
    // graph edge, not its hard-set `is_path`.
    Case {
        kind: EditKind::CfgAttrDeclRejected, name: "cfg-attr-extraction-refused",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[cfg_attr(unix, path = "sub/child.rs")]
mod child {
    fn helper() -> u32 {
        1
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[cfg_attr(unix, path = "sub/child.rs")]
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("conditional"),
        allowed: &[],
        must_mention: None,
    },
    Case {
        kind: EditKind::VisChangedSameFile, name: "vis-r7-shape-unmoved",
        base: &[("src/parent.rs", "fn f() -> u32 {\n    1\n}\n")],
        head: &[("src/parent.rs", "pub(super) fn f() -> u32 {\n    1\n}\n")],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::VisibilityWidened]),
        allowed: &[],
        must_mention: Some("fn f"),
    },
    Case {
        kind: EditKind::RootOtherGroupUse, name: "proven-group-use-from-elsewhere",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    super::top()
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

use foo::{top};

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    super::top()
}
"#),
        ],
        // Round 3: any `super` in a recipe-moved item refuses before
        // the helper import's provenance is diagnosed.
        path_loaded: &[], expect: Expect::Refusal("super path"),
        allowed: &[],
        must_mention: None,
    },
    Case {
        kind: EditKind::TestsOutKeepsMovedUse, name: "tests-out-child-keeps-moved-use",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn top() -> u32 {
    2
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    #[test]
    fn counts() {
        let _ = RefCell::new(1);
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn top() -> u32 {
    2
}

#[cfg(test)]
mod tests;
"#),
            ("src/parent/tests.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
use std::cell::RefCell;

#[test]
fn counts() {
    let _ = RefCell::new(1);
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::TestsOut, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    Case {
        kind: EditKind::RefusalMacroDefSwap, name: "macro-definition-swap",
        base: &[("src/a.rs", "macro_rules! value {\n    () => {\n        1\n    };\n}\n\nmacro_rules! value {\n    () => {\n        2\n    };\n}\n\nfn helper() -> u32 {\n    value!()\n}\n")],
        head: &[("src/a.rs", "macro_rules! value {\n    () => {\n        2\n    };\n}\n\nmacro_rules! value {\n    () => {\n        1\n    };\n}\n\nfn helper() -> u32 {\n    value!()\n}\n")],
        path_loaded: &[], expect: Expect::Refusal("macro textual scope"),
        allowed: &[],
        must_mention: None,
    },
    Case {
        kind: EditKind::HelperTestsOutOnly, name: "testsout-helper-overproof",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn top() -> u32 {
    2
}

mod tests {
    #[test]
    fn t() {
        super::upstream();
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn top() -> u32 {
    2
}

mod tests;

use super::{upstream};
"#),
            ("src/parent/tests.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
#[test]
fn t() {
    super::upstream();
}
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("no such item in the parent module"),
        allowed: &[],
        must_mention: None,
    },
    // Resolvable-but-unused twin of the overproof: the import
    // resolves in the parent module, so the root keeps its
    // moved-bodies violation (and the extraction allow) instead of
    // refusing.
    Case {
        kind: EditKind::HelperTestsOutOnly, name: "testsout-super-group-resolvable-unused",
        base: &[
            ("src/lib.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod parent;

pub fn upstream() {}
"#),
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn top() -> u32 {
    2
}

mod tests {
    #[test]
    fn t() {
        super::top();
    }
}
"#),
        ],
        head: &[
            ("src/lib.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod parent;

pub fn upstream() {}
"#),
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn top() -> u32 {
    2
}

mod tests;

use super::{upstream};
"#),
            ("src/parent/tests.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
#[test]
fn t() {
    super::top();
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::UseChanged]),
        allowed: &[AllowedKind::TestsOut, AllowedKind::NewFileHeader],
        must_mention: Some("unused by moved bodies"),
    },
    Case {
        kind: EditKind::HelperTestsOutOnly, name: "testsout-super-group-crate-root-refused",
        base: &[("src/lib.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn top() -> u32 {
    2
}

mod tests {
    #[test]
    fn t() {
        super::top();
    }
}
"#)],
        head: &[
            ("src/lib.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn top() -> u32 {
    2
}

#[path = "lib/tests.rs"]
mod tests;

use super::{ghost};
"#),
            ("src/lib/tests.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/lib.rs
#[test]
fn t() {
    super::top();
}
"#),
        ],
        // A crate root has no parent module, so the scope is empty
        // and complete: the unresolvable import refuses (a `super`
        // import at the root is one rustc rejects too).
        path_loaded: &[], expect: Expect::Refusal("no such item in the parent module"),
        allowed: &[],
        must_mention: None,
    },
    Case {
        kind: EditKind::HelperTestsOutOnly, name: "testsout-super-group-generated-scope-unused",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn top() -> u32 {
    2
}

mod tests {
    #[test]
    fn t() {
        super::upstream();
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn top() -> u32 {
    2
}

mod tests;

use super::{parent};
"#),
            ("src/parent/tests.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
#[test]
fn t() {
    super::upstream();
}
"#),
        ],
        // The import resolves only through the generated stem
        // parent's scope (`mod parent;`), so the root keeps its
        // moved-bodies violation instead of refusing.
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::UseChanged]),
        allowed: &[AllowedKind::TestsOut, AllowedKind::NewFileHeader],
        must_mention: Some("unused by moved bodies"),
    },
    Case {
        kind: EditKind::GenericsKept, name: "where-bound-only-fires",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub trait LocalBound {}

impl External where External: LocalBound {
    pub fn f(&self) -> u32 {
        1
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub trait LocalBound {}

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
impl External where External: LocalBound {
    pub fn f(&self) -> u32 {
        1
    }
}
"#),
        ],
        // The self type is external to the fragment (silent on both
        // sides); only the where-clause bound obliges an import.
        path_loaded: &[], expect: Expect::Refusal("without an import"),
        allowed: &[],
        must_mention: None,
    },
    Case {
        kind: EditKind::SuperGroupNewInChild, name: "super-group-new-in-child",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
use super::{top};

fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::UseChanged]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("not the facade line"),
    },
    Case {
        kind: EditKind::SuperGroupMovesWithTestsOut, name: "super-group-moves-with-tests-out",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn top() -> u32 {
    2
}

fn upstream() {}

mod tests {
    use super::{upstream};

    #[test]
    fn t() {
        upstream();
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn top() -> u32 {
    2
}

fn upstream() {}

mod tests;
"#),
            ("src/parent/tests.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
use super::{upstream};

#[test]
fn t() {
    upstream();
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::TestsOut, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    Case {
        kind: EditKind::PinnedFileMacro, name: "file-macro-item-moved",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn here() -> &'static str {
    file!()
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn here() -> &'static str {
    file!()
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::PinnedMoved]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("file!"),
    },
    Case {
        kind: EditKind::FileMacroStays, name: "file-macro-stays",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn here() -> &'static str {
    file!()
}

fn helper() -> u32 {
    1
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn here() -> &'static str {
    file!()
}

mod child;
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    Case {
        kind: EditKind::R13LineColMoves, name: "r13-line-col-moves",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn pos() -> u32 {
    line!() + column!()
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn pos() -> u32 {
    line!() + column!()
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    Case {
        kind: EditKind::DocLiteralAttrMoves, name: "explicit-doc-literal-moves",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[doc = "plain text"]
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
#[doc = "plain text"]
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    Case {
        kind: EditKind::RefusalNonLiteralDoc, name: "non-literal-doc-refused",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[doc = concat!("a", "b")]
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
#[doc = concat!("a", "b")]
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("non-literal #[doc]"),
        allowed: &[],
        must_mention: None,
    },
    Case {
        kind: EditKind::FacadePrivateForPub, name: "facade-private-for-pub-item",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

use self::child::*;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::UseChanged]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("narrows"),
    },
    Case {
        kind: EditKind::FacadeOverWide, name: "facade-over-wide",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub(crate) fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub use self::child::*;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub(crate) fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::UseChanged]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("over-wide"),
    },
    Case {
        kind: EditKind::FacadeArbitraryPubIn, name: "facade-arbitrary-pub-in",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub(crate) fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub(in crate::other) use self::child::*;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub(crate) fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::UseChanged]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("required pub(crate)"),
    },
    Case {
        kind: EditKind::FacadeMissingForPub, name: "facade-missing-for-pub-item",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::UseChanged]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("facade missing"),
    },
    Case {
        kind: EditKind::FacadePubExact, name: "facade-pub-exact",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub use self::child::*;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Facade],
        must_mention: None,
    },
    Case {
        kind: EditKind::FacadeCrateExact, name: "facade-crate-exact",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub(crate) fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub(crate) use self::child::*;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub(crate) fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Facade],
        must_mention: None,
    },
    Case {
        kind: EditKind::FacadeNamedExactCover, name: "facade-named-exact-cover",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub(crate) fn deliver() -> u32 {
    1
}

fn helper() -> u32 {
    2
}

pub fn top() -> u32 {
    3
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub(crate) use self::child::deliver;

pub fn top() -> u32 {
    3
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub(crate) fn deliver() -> u32 {
    1
}

fn helper() -> u32 {
    2
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::RootHelperImport],
        must_mention: None,
    },
    // A renamed re-export is not a facade form: `use
    // self::child::deliver as serve` changes the root path, so the
    // use classifier rejects the shape and the moved item keeps its
    // missing-facade violation. Two `UseChanged` violations.
    Case {
        kind: EditKind::FacadeRenameRejected, name: "facade-rename-rejected",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub(crate) fn deliver() -> u32 {
    1
}

fn helper() -> u32 {
    2
}

pub fn top() -> u32 {
    3
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub(crate) use self::child::deliver as serve;

pub fn top() -> u32 {
    3
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub(crate) fn deliver() -> u32 {
    1
}

fn helper() -> u32 {
    2
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::UseChanged, ViolationKind::UseChanged]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("unexpected use shape"),
    },
    // A nested child keeps its root path through a re-export written
    // where the child resolves: inside the declaring inline module.
    // The named import covers the moved public item exactly.
    Case {
        kind: EditKind::FacadeNestedInnerNamed, name: "facade-nested-inner-named",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    pub fn helper() -> u32 {
        1
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    #[path = "../child.rs"]
    mod child;

    pub use self::child::helper;
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::RootHelperImport],
        must_mention: None,
    },
    // Glob twin of the case above: the re-export inside the declaring
    // module covers the moved public item.
    Case {
        kind: EditKind::FacadeNestedInnerGlob, name: "facade-nested-inner-glob",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    pub fn helper() -> u32 {
        1
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    #[path = "../child.rs"]
    mod child;

    pub use self::child::*;
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Facade],
        must_mention: None,
    },
    // The same named import written at the root cannot resolve to the
    // nested child (there is no `crate::parent::child`), so it covers
    // nothing. The nested allowlist refuses the moved twin: no
    // same-module re-import restores its path.
    Case {
        kind: EditKind::FacadeNestedWrongRootNamed, name: "facade-nested-wrong-root-named",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    pub fn helper() -> u32 {
        1
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub use self::child::helper;

mod m {
    #[path = "../child.rs"]
    mod child;
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[],
        expect: Expect::Refusal("not provable as pure move: fn `helper` needs a same-module re-import"),
        allowed: &[],
        must_mention: None,
    },
    // Glob twin of the case above: the root glob names no child,
    // and the nested allowlist refuses the moved twin for the missing
    // same-module re-import.
    Case {
        kind: EditKind::FacadeNestedWrongRootGlob, name: "facade-nested-wrong-root-glob",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    pub fn helper() -> u32 {
        1
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub use self::child::*;

mod m {
    #[path = "../child.rs"]
    mod child;
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[],
        expect: Expect::Refusal("not provable as pure move: fn `helper` needs a same-module re-import"),
        allowed: &[],
        must_mention: None,
    },
    // The named import inside a different inline module resolves to
    // that module's (absent) child, not the tied one: same double miss.
    // The nested allowlist refuses the moved twin for the missing
    // same-module re-import.
    Case {
        kind: EditKind::FacadeNestedWrongInlineNamed, name: "facade-nested-wrong-inline-named",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    pub fn helper() -> u32 {
        1
    }
}

mod other {
    fn keeper() -> u32 {
        0
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    #[path = "../child.rs"]
    mod child;
}

mod other {
    pub use self::child::helper;

    fn keeper() -> u32 {
        0
    }
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[],
        expect: Expect::Refusal("not provable as pure move: fn `helper` needs a same-module re-import"),
        allowed: &[],
        must_mention: None,
    },
    // Glob twin of the case above: same allowlist refusal.
    Case {
        kind: EditKind::FacadeNestedWrongInlineGlob, name: "facade-nested-wrong-inline-glob",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    pub fn helper() -> u32 {
        1
    }
}

mod other {
    fn keeper() -> u32 {
        0
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    #[path = "../child.rs"]
    mod child;
}

mod other {
    pub use self::child::*;

    fn keeper() -> u32 {
        0
    }
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[],
        expect: Expect::Refusal("not provable as pure move: fn `helper` needs a same-module re-import"),
        allowed: &[],
        must_mention: None,
    },
    // The placement rule also keys a top-level child: a named import
    // inside an inline module cannot resolve to it.
    Case {
        kind: EditKind::FacadePlainWrongInlineNamed, name: "facade-plain-wrong-inline-named",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn helper() -> u32 {
    1
}

mod m {
    fn keeper() -> u32 {
        0
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

mod m {
    pub use self::child::helper;

    fn keeper() -> u32 {
        0
    }
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::UseChanged, ViolationKind::UseChanged]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("does not resolve to the tied child"),
    },
    // Glob twin of the case above.
    Case {
        kind: EditKind::FacadePlainWrongInlineGlob, name: "facade-plain-wrong-inline-glob",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn helper() -> u32 {
    1
}

mod m {
    fn keeper() -> u32 {
        0
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

mod m {
    pub use self::child::*;

    fn keeper() -> u32 {
        0
    }
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::UseChanged, ViolationKind::UseChanged]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("does not resolve to the tied child"),
    },
    Case {
        kind: EditKind::FacadePinExact, name: "facade-pin-exact",
        base: &[
            ("src/lib.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod engine;
"#),
            ("src/engine.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod parent;
"#),
            ("src/engine/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub(super) fn secret() -> u32 {
    7
}

pub fn top() -> u32 {
    2
}
"#),
        ],
        head: &[
            ("src/lib.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod engine;
"#),
            ("src/engine.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod parent;
"#),
            ("src/engine/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub(in crate::engine) use self::child::*;

pub fn top() -> u32 {
    2
}
"#),
            ("src/engine/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/engine/parent.rs
pub(in crate::engine) fn secret() -> u32 {
    7
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Visibility, AllowedKind::Facade],
        must_mention: None,
    },
    Case {
        kind: EditKind::RefusalFacadeMixedPins, name: "facade-mixed-pins-refused",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub(in crate::a) fn first() -> u32 {
    1
}

pub(in crate::b) fn second() -> u32 {
    2
}

pub fn top() -> u32 {
    3
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub(crate) use self::child::*;

pub fn top() -> u32 {
    3
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub(in crate::a) fn first() -> u32 {
    1
}

pub(in crate::b) fn second() -> u32 {
    2
}
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("unique facade visibility"),
        allowed: &[],
        must_mention: None,
    },
    Case {
        kind: EditKind::FacadeNamedMismatch, name: "facade-named-mismatch",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub(crate) fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

use self::child::helper;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub(crate) fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::UseChanged, ViolationKind::UseChanged]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("does not match"),
    },
    Case {
        kind: EditKind::MacroCallEnvelopeChanged, name: "macro-call-envelope-changed",
        base: &[
            ("src/a.rs", "foo!();\n"),
            ("src/b.rs", "pub fn other() -> u32 {\n    0\n}\n"),
        ],
        head: &[
            ("src/a.rs", ""),
            ("src/b.rs", "pub fn other() -> u32 {\n    0\n}\n\nfoo!();\n"),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::EnvelopeChanged]),
        allowed: &[],
        must_mention: Some("foo"),
    },
    Case {
        kind: EditKind::FacadeNarrowCrate, name: "facade-narrow-crate",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub(crate) use self::child::*;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::UseChanged]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("narrows"),
    },
    Case {
        kind: EditKind::FacadeNamedPinExact, name: "facade-named-pin-exact",
        base: &[
            ("src/lib.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod engine;
"#),
            ("src/engine.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod parent;
"#),
            ("src/engine/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub(super) fn secret() -> u32 {
    7
}

pub fn top() -> u32 {
    2
}
"#),
        ],
        head: &[
            ("src/lib.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod engine;
"#),
            ("src/engine.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod parent;
"#),
            ("src/engine/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub(in crate :: engine) use self::child::secret;

pub fn top() -> u32 {
    2
}
"#),
            ("src/engine/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/engine/parent.rs
pub(in crate::engine) fn secret() -> u32 {
    7
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Visibility, AllowedKind::RootHelperImport],
        must_mention: None,
    },
    // Round 3: `super` in a moved item is refused at file level.
    Case {
        kind: EditKind::RefusalSuperInMoved, name: "super-in-moved-refused",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    super::top()
}

fn helper_crate() -> u32 {
    super::super::crate_top()
}

pub fn top() -> u32 {
    2
}

pub fn crate_top() -> u32 {
    3
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}

pub fn crate_top() -> u32 {
    3
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    super::top()
}

fn helper_crate() -> u32 {
    super::super::crate_top()
}
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("super path"),
        allowed: &[],
        must_mention: None,
    },
    // Round 3: nested `super::super` inside a moved inline module is refused.
    Case {
        kind: EditKind::RefusalSuperSuperNested, name: "super-super-nested-refused",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub mod outer {
    pub fn deep() -> u32 {
        super::super::top()
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub mod outer {
    pub fn deep() -> u32 {
        super::super::top()
    }
}
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("super path"),
        allowed: &[],
        must_mention: None,
    },
    // Round 3 twin: `super` inside a tests-out child stays healthy.
    Case {
        kind: EditKind::SuperTestsOutUnaffected, name: "super-tests-out-unaffected",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}

mod tests {
    #[test]
    fn it_adds() {
        assert_eq!(super::helper() + 1, 2);
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}

mod tests;
"#),
            ("src/parent/tests.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
#[test]
fn it_adds() {
    assert_eq!(super::helper() + 1, 2);
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::TestsOut, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    // Round 3: any `#[path]` anywhere is refused.
    Case {
        kind: EditKind::RefusalPathAnywhere, name: "path-misses-tied-child",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "other/child.rs"]
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        // The loader is modeled: the value resolves away from the
        // tied child, which stays undeclared.
        path_loaded: &["src/parent.rs"], expect: Expect::Violations(&[ViolationKind::WrongDeclForm, ViolationKind::EnvelopeChanged, ViolationKind::ModChanged]),
        allowed: &[AllowedKind::NewFileHeader],
        must_mention: None,
    },
    // Devin's R4 trap with an absolute loader: lib.rs loads
    // the root from an absolute path, an unrelated sibling child.rs
    // exists, and the split adds a plain `mod child;`. The absolute
    // value is unresolvable, so the query refuses on the loader
    // before any declaration is validated.
    Case {
        kind: EditKind::RefusalPathAbsolute, name: "path-absolute-refused",
        base: &[
            ("src/lib.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "/var/tmp/repo/src/loaded.rs"]
mod loaded;
"#),
            ("src/loaded.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn staying() -> u32 {
    9
}
"#),
        ],
        head: &[
            ("src/lib.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "/var/tmp/repo/src/loaded.rs"]
mod loaded;
"#),
            ("src/loaded.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/loaded/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/loaded.rs
fn helper() -> u32 {
    1
}
"#),
            ("src/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn staying() -> u32 {
    9
}
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("#[path]"),
        allowed: &[],
        must_mention: None,
    },
    // Round 3: `macro_rules!` inside a function body is refused.
    Case {
        kind: EditKind::RefusalMacroInBody, name: "macro-in-fn-body-refused",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    macro_rules! seven {
        () => {
            7
        };
    }
    seven!()
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    macro_rules! seven {
        () => {
            7
        };
    }
    seven!()
}
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("macro textual scope"),
        allowed: &[],
        must_mention: None,
    },
    // Round 3: `macro_rules!` nested in blocks is refused.
    Case {
        kind: EditKind::RefusalMacroInNestedBlock, name: "macro-in-nested-block-refused",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    {
        macro_rules! seven {
            () => {
                7
            };
        }
        seven!()
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    {
        macro_rules! seven {
            () => {
                7
            };
        }
        seven!()
    }
}
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("macro textual scope"),
        allowed: &[],
        must_mention: None,
    },
    // Round 3: `macro_rules!` inside a macro call is refused.
    Case {
        kind: EditKind::RefusalMacroInMacro, name: "macro-in-macro-refused",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
foo! {
    macro_rules! bar {
        () => {};
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
foo! {
    macro_rules! bar {
        () => {};
    }
}
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("macro textual scope"),
        allowed: &[],
        must_mention: None,
    },
    // Round 3 twin: a `~~~` doctest pins byte-exact like a backtick fence.
    Case {
        kind: EditKind::PinnedTildeDoctest, name: "tilde-doctest-pinned",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
/// Adds one.
///
/// ~~~
/// let x = f(1);
/// ~~~
pub fn f(x: u32) -> u32 {
    x + 1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub use self::child::*;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
/// Adds one.
///
/// ~~~
/// let x = f(1);
/// ~~~
pub fn f(x: u32) -> u32 {
    x + 1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::PinnedMoved]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Facade],
        must_mention: Some("doctest"),
    },
    // Round 3 twin: a staying `~~~` doctest plus an ordinary move.
    Case {
        kind: EditKind::TildeDoctestStays, name: "tilde-doctest-stays",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

/// Staying.
///
/// ~~~
/// let x = 1;
/// ~~~
pub fn staying(x: u32) -> u32 {
    x
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

/// Staying.
///
/// ~~~
/// let x = 1;
/// ~~~
pub fn staying(x: u32) -> u32 {
    x
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    // Round 3: changing a fence kind is a token change, refused by the pin.
    Case {
        kind: EditKind::DoctestFenceKindChanged, name: "doctest-fence-kind-changed",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
/// Adds one.
///
/// ```
/// let x = f(1);
/// ```
pub fn f(x: u32) -> u32 {
    x + 1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
/// Adds one.
///
/// ~~~
/// let x = f(1);
/// ~~~
pub fn f(x: u32) -> u32 {
    x + 1
}

pub fn top() -> u32 {
    2
}
"#)],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::ChangedTokens]),
        allowed: &[],
        must_mention: Some("f"),
    },
    // Round 3: a facaded `use super::*` that moves to the child is refused.
    Case {
        kind: EditKind::RefusalMovedFacadeUse, name: "moved-facade-glob-refused",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
use super::*;

fn helper() -> u32 {
    shaped()
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
use super::*;

fn helper() -> u32 {
    shaped()
}
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("use super::*"),
        allowed: &[],
        must_mention: None,
    },
    // Round 4: Devin's field-doctest probe — a moved struct whose
    // public field carries a fenced doctest pins like an item doctest.
    Case {
        kind: EditKind::NestedFieldDoctest, name: "nested-field-doctest",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub struct Row {
    /// Value.
    ///
    /// ```
    /// let v = 1;
    /// ```
    pub value: u32,
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub use self::child::*;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub struct Row {
    /// Value.
    ///
    /// ```
    /// let v = 1;
    /// ```
    pub value: u32,
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::PinnedMoved]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Facade],
        must_mention: Some("doctest"),
    },
    // Round 4: enum-variant doctest, tilde spelling, pins on move.
    Case {
        kind: EditKind::NestedVariantDoctest, name: "nested-variant-doctest",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub enum Kind {
    /// One.
    ///
    /// ~~~
    /// let k = 1;
    /// ~~~
    One,
    Two,
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub use self::child::*;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub enum Kind {
    /// One.
    ///
    /// ~~~
    /// let k = 1;
    /// ~~~
    One,
    Two,
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::PinnedMoved]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Facade],
        must_mention: Some("doctest"),
    },
    // Round 4: union-field doctest in explicit `#[doc]` form pins.
    Case {
        kind: EditKind::NestedUnionDoctest, name: "nested-union-doctest",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub union Bits {
    #[doc = "Word.\n```\nlet w = 1;\n```"]
    pub word: u32,
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub use self::child::*;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub union Bits {
    #[doc = "Word.\n```\nlet w = 1;\n```"]
    pub word: u32,
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::PinnedMoved]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Facade],
        must_mention: Some("doctest"),
    },
    // Round 4 twin: staying nested docs plus an ordinary move.
    Case {
        kind: EditKind::NestedDocsStay, name: "nested-docs-stay",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub struct Row {
    /// Value.
    ///
    /// ```
    /// let v = 1;
    /// ```
    pub value: u32,
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub struct Row {
    /// Value.
    ///
    /// ```
    /// let v = 1;
    /// ```
    pub value: u32,
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    // Round 4: doc comments are tokens (the lexer desugars them into
    // `#[doc]`), so an edited doc line inside a moved macro call is a
    // visible token change, never a silent green.
    Case {
        kind: EditKind::MacroDocsEdited, name: "macro-docs-edited",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
foo! {
    /// hello
    bar
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
foo! {
    /// HELLO
    bar
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::ChangedTokens]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("foo"),
    },
    // Round 4: file-level inner attributes (module docs live here)
    // belong to no item, so any change refuses byte-exact.
    Case {
        kind: EditKind::InnerAttrsChanged, name: "inner-attrs-changed",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Module docs.
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Changed docs.
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("inner attributes"),
        allowed: &[],
        must_mention: None,
    },
    // Round 4: Devin's serde probe — a `super::` path encoded in an
    // attribute string refuses like a direct path.
    Case {
        kind: EditKind::EncodedSuperSerde, name: "encoded-super-serde",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[serde(with = "super::as_str")]
struct Row;

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
#[serde(with = "super::as_str")]
struct Row;
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("encoded module path"),
        allowed: &[],
        must_mention: None,
    },
    // Round 4: raw strings encode paths too.
    Case {
        kind: EditKind::EncodedCrateRaw, name: "encoded-crate-raw",
        base: &[("src/parent.rs", r##"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> &'static str {
    r#"crate::x"#
}

pub fn top() -> u32 {
    2
}
"##)],
        head: &[
            ("src/parent.rs", r##"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"##),
            ("src/parent/child.rs", r##"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> &'static str {
    r#"crate::x"#
}
"##),
        ],
        path_loaded: &[], expect: Expect::Refusal("encoded module path"),
        allowed: &[],
        must_mention: None,
    },
    // Round 4: `self::` in a body string refuses.
    Case {
        kind: EditKind::EncodedSelfBody, name: "encoded-self-body",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    let _p = "self::x";
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    let _p = "self::x";
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("encoded module path"),
        allowed: &[],
        must_mention: None,
    },
    // Round 4 twin: a moved item with a non-path string stays green.
    Case {
        kind: EditKind::PlainStringMoves, name: "plain-string-moves",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> &'static str {
    "hello"
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> &'static str {
    "hello"
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    // Round 4 twin: tests-out preserves the module path, so encoded
    // paths there resolve identically and stay exempt.
    Case {
        kind: EditKind::EncodedTestsOut, name: "encoded-tests-out",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn top() -> u32 {
    2
}

mod tests {
    #[test]
    fn it_adds() {
        let _p = "super::x";
        assert_eq!(1 + 1, 2);
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn top() -> u32 {
    2
}

mod tests;
"#),
            ("src/parent/tests.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
#[test]
fn it_adds() {
    let _p = "super::x";
    assert_eq!(1 + 1, 2);
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::TestsOut, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    // Round 4 twin: only fenced doctests pin — a moved item with
    // plain prose docs (item and field) stays green.
    Case {
        kind: EditKind::PlainDocMoves, name: "plain-doc-moves",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub struct Row {
    /// The value, plain prose.
    pub value: u32,
}

/// Adds one.
pub fn helper(x: u32) -> u32 {
    x + 1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub use self::child::*;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub struct Row {
    /// The value, plain prose.
    pub value: u32,
}

/// Adds one.
pub fn helper(x: u32) -> u32 {
    x + 1
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Facade],
        must_mention: None,
    },
    // Round 5: Devin's inherent-impl probe — the moved method's own
    // tokens are clean, but its impl header names `super::Row`, which
    // rebases under the move.
    Case {
        kind: EditKind::RefusalImplSuperSelf, name: "impl-super-self-refused",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
impl super::Row {
    fn helper() -> u32 {
        1
    }

    fn stay() -> u32 {
        3
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

impl super::Row {
    fn stay() -> u32 {
        3
    }
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
impl super::Row {
    fn helper() -> u32 {
        1
    }
}
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("super path"),
        allowed: &[],
        must_mention: None,
    },
    // Round 5: a `super::` trait path in the impl header refuses too.
    Case {
        kind: EditKind::RefusalImplSuperTrait, name: "impl-super-trait-refused",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
impl super::Marker for Row {
    fn helper() -> u32 {
        1
    }

    fn stay() -> u32 {
        3
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

impl super::Marker for Row {
    fn stay() -> u32 {
        3
    }
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
impl super::Marker for Row {
    fn helper() -> u32 {
        1
    }
}
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("super path"),
        allowed: &[],
        must_mention: None,
    },
    // Round 5: a `super::` bound in the where-clause refuses.
    Case {
        kind: EditKind::RefusalImplWhereSuper, name: "impl-where-super-refused",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
impl<T> Holder<T>
where
    T: super::Bound,
{
    fn helper() -> u32 {
        1
    }

    fn stay() -> u32 {
        3
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

impl<T> Holder<T>
where
    T: super::Bound,
{
    fn stay() -> u32 {
        3
    }
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
impl<T> Holder<T>
where
    T: super::Bound,
{
    fn helper() -> u32 {
        1
    }
}
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("super path"),
        allowed: &[],
        must_mention: None,
    },
    // Round 5: an encoded path in an impl-header attribute refuses.
    Case {
        kind: EditKind::RefusalImplEncodedAttr, name: "impl-encoded-attr-refused",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[serde(with = "super::as_str")]
impl RowOps {
    fn helper() -> u32 {
        1
    }

    fn stay() -> u32 {
        3
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

#[serde(with = "super::as_str")]
impl RowOps {
    fn stay() -> u32 {
        3
    }
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
#[serde(with = "super::as_str")]
impl RowOps {
    fn helper() -> u32 {
        1
    }
}
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("encoded module path"),
        allowed: &[],
        must_mention: None,
    },
    // Round 5 twin: a method under a plain impl header moves green —
    // headers feed the scans but never refuse by themselves.
    Case {
        kind: EditKind::ImplPlainMoves, name: "impl-plain-moves",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
impl Row {
    fn helper() -> u32 {
        1
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
impl Row {
    fn helper() -> u32 {
        1
    }
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    // Round 5: a fenced doctest on a non-empty impl header pins the
    // members moving under it.
    Case {
        kind: EditKind::PinnedImplDoctest, name: "pinned-impl-doctest",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
/// Row operations.
///
/// ```
/// let x = 1;
/// ```
impl Row {
    fn helper() -> u32 {
        1
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
/// Row operations.
///
/// ```
/// let x = 1;
/// ```
impl Row {
    fn helper() -> u32 {
        1
    }
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::PinnedMoved]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("doctest"),
    },
    // Round 5 twin: a doctest-impl that stays plus an ordinary move.
    Case {
        kind: EditKind::ImplDoctestStays, name: "impl-doctest-stays",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

/// Row operations.
///
/// ```
/// let x = 1;
/// ```
impl Row {
    fn staying() -> u32 {
        1
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

/// Row operations.
///
/// ```
/// let x = 1;
/// ```
impl Row {
    fn staying() -> u32 {
        1
    }
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    // Round 5: a `super::` supertrait bound refuses like an impl path.
    Case {
        kind: EditKind::RefusalTraitSuperBound, name: "trait-super-bound-refused",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
trait Ops: super::Marker {
    fn helper() -> u32 {
        1
    }

    fn stay() -> u32 {
        3
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

trait Ops: super::Marker {
    fn stay() -> u32 {
        3
    }
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
trait Ops: super::Marker {
    fn helper() -> u32 {
        1
    }
}
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("super path"),
        allowed: &[],
        must_mention: None,
    },
    // Round 5: whitespace inside an encoded path is ignored like a
    // path parser ignores it.
    Case {
        kind: EditKind::EncodedSpacedPath, name: "encoded-spaced-path",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[serde(with = "super :: as_str")]
struct Row;

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
#[serde(with = "super :: as_str")]
struct Row;
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("encoded module path"),
        allowed: &[],
        must_mention: None,
    },
    // Round 5 twin: whitespace without a path stays green.
    Case {
        kind: EditKind::PlainSpacedString, name: "plain-spaced-string",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> &'static str {
    "hello world"
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> &'static str {
    "hello world"
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    // Round 6: an encoded path in an extern-block header attribute
    // refuses like impl/trait headers. Killing test for the extern
    // header push: deleting the push turns this green.
    Case {
        kind: EditKind::RefusalExternEncodedAttr, name: "extern-encoded-attr-refused",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[some_attr(with = "super::as_str")]
unsafe extern "C" {
    fn foreign(input: u32) -> u32;
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
#[some_attr(with = "super::as_str")]
unsafe extern "C" {
    fn foreign(input: u32) -> u32;
}
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("encoded module path"),
        allowed: &[],
        must_mention: None,
    },
    // Q3: the same tokens up to rustfmt's own reflows at the new nesting.
    // Every base/head side below is the pinned rustfmt's canonical output
    // at its own depth (joined lines sit at 97-99 columns, split forms one
    // level deeper), so the suites also pin the toolchain's reflow shapes.
    Case {
        kind: EditKind::FmtReflowTestsOut, name: "fmt-reflow-signature-tests-out",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn production() -> u32 {
    7
}

#[cfg(test)]
mod tests {
    /// Adds three values (the doc comment rides the move).
    fn reflowed_signature(
        first_value: u32,
        second_value_xxxxx: u32,
        third_value_xxxxxx: u32,
    ) -> u32 {
        first_value + second_value_xxxxx + third_value_xxxxxx
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn production() -> u32 {
    7
}

#[cfg(test)]
mod tests;
"#),
            ("src/parent/tests.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
/// Adds three values (the doc comment rides the move).
fn reflowed_signature(first_value: u32, second_value_xxxxx: u32, third_value_xxxxxx: u32) -> u32 {
    first_value + second_value_xxxxx + third_value_xxxxxx
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::TestsOut, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    Case {
        kind: EditKind::FmtReflowMatchArms, name: "fmt-reflow-match-arms",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub enum Event {
    Read { offset: usize },
    Assign { offset: usize },
    Emit { offset: usize },
}

#[cfg(test)]
mod tests {
    use super::Event;

    fn reflowed_arms(event: &Event) -> usize {
        let offset = match event {
            Event::Read { offset, .. }
            | Event::Assign { offset, .. }
            | Event::Emit { offset, .. } => *offset,
        };
        offset
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub enum Event {
    Read { offset: usize },
    Assign { offset: usize },
    Emit { offset: usize },
}

#[cfg(test)]
mod tests;
"#),
            ("src/parent/tests.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
use super::Event;

fn reflowed_arms(event: &Event) -> usize {
    let offset = match event {
        Event::Read { offset, .. } | Event::Assign { offset, .. } | Event::Emit { offset, .. } => {
            *offset
        }
    };
    offset
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::TestsOut, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    Case {
        kind: EditKind::FmtReflowNegativeTwin, name: "fmt-reflow-negative-twin",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub enum Event {
    Read { offset: usize },
    Assign { offset: usize },
    Emit { offset: usize },
}

#[cfg(test)]
mod tests {
    use super::Event;

    fn reflowed_arms(event: &Event) -> usize {
        let offset = match event {
            Event::Read { offset, .. }
            | Event::Assign { offset, .. }
            | Event::Emit { offset, .. } => *offset,
        };
        offset
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub enum Event {
    Read { offset: usize },
    Assign { offset: usize },
    Emit { offset: usize },
}

#[cfg(test)]
mod tests;
"#),
            ("src/parent/tests.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
use super::Event;

fn reflowed_arms(event: &Event) -> usize {
    let offset = match event {
        Event::Read { offset, .. } | Event::Assign { offset, .. } | Event::Emit { offset, .. } => {
            *offset + 1
        }
    };
    offset
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::ChangedTokens]),
        allowed: &[AllowedKind::TestsOut, AllowedKind::NewFileHeader],
        must_mention: Some("reflowed_arms"),
    },
    Case {
        kind: EditKind::FmtReflowNegativeTwin, name: "fmt-reflow-same-file-is-edit",
        base: &[("src/a.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn reflowed_signature(
    first_value: u32,
    second_value_xxxxx: u32,
    third_value_xxxxxx: u32,
) -> u32 {
    first_value + second_value_xxxxx + third_value_xxxxxx
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[("src/a.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn reflowed_signature(first_value: u32, second_value_xxxxx: u32, third_value_xxxxxx: u32) -> u32 {
    first_value + second_value_xxxxx + third_value_xxxxxx
}

pub fn top() -> u32 {
    2
}
"#)],
        // Reflow slack exists only for moves: the same reflow in place
        // is an edit, so the stage-3 matcher must skip same positions
        // (Q175).
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::ChangedTokens]),
        allowed: &[],
        must_mention: Some("reflowed_signature"),
    },
    Case {
        kind: EditKind::FmtReflowMatchArms, name: "fmt-reflow-inside-moved-mod",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    fn reflowed_signature(
        first_value: u32,
        second_value_xxxxx: u32,
        third_value: u32,
    ) -> u32 {
        first_value + second_value_xxxxx + third_value
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
mod m {
    fn reflowed_signature(first_value: u32, second_value_xxxxx: u32, third_value: u32) -> u32 {
        first_value + second_value_xxxxx + third_value
    }
}
"#),
        ],
        // Positive control for the stage-3 Mod exclusion (Q177): the
        // reflowed inner item matches through stage 3 while the module
        // shell matches exactly, so the move proves.
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    Case {
        kind: EditKind::FmtReflowMultilineString, name: "fmt-reflow-multiline-string",
        base: &[("src/parent.rs", r##"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn production() -> u32 {
    7
}

#[cfg(test)]
mod tests {
    #[cfg(test)]
    fn golden_output(
        first_value: u32,
        second_value_xxxxxxxx: u32,
        third_value_xxxxxxx: u32,
    ) -> bool {
        let expected = r#"line one
    indented continuation
line three
"#;
        let total = first_value + second_value_xxxxxxxx + third_value_xxxxxxx;
        total == 0 && expected.len() > 3
    }
}
"##)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn production() -> u32 {
    7
}

#[cfg(test)]
mod tests;
"#),
            ("src/parent/tests.rs", r##"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
#[cfg(test)]
fn golden_output(first_value: u32, second_value_xxxxxxxx: u32, third_value_xxxxxxx: u32) -> bool {
    let expected = r#"line one
    indented continuation
line three
"#;
    let total = first_value + second_value_xxxxxxxx + third_value_xxxxxxx;
    total == 0 && expected.len() > 3
}
"##),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::TestsOut, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    Case {
        kind: EditKind::FmtReflowMethod, name: "fmt-reflow-method",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn production() -> u32 {
    7
}

#[cfg(test)]
mod tests {
    struct Fixture {
        first_value: u32,
    }

    impl Fixture {
        fn reflowed_method(
            &self,
            second_value_xxxxxxxxxxx: u32,
            third_value_xxxxxxxxxx: u32,
        ) -> u32 {
            self.first_value + second_value_xxxxxxxxxxx + third_value_xxxxxxxxxx
        }
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn production() -> u32 {
    7
}

#[cfg(test)]
mod tests;
"#),
            ("src/parent/tests.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
struct Fixture {
    first_value: u32,
}

impl Fixture {
    fn reflowed_method(&self, second_value_xxxxxxxxxxx: u32, third_value_xxxxxxxxxx: u32) -> u32 {
        self.first_value + second_value_xxxxxxxxxxx + third_value_xxxxxxxxxx
    }
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::TestsOut, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    // A sibling `#[path]` value in a `mod.rs` root resolves beside the
    // file, which is also the root's flat child directory.
    Case {
        kind: EditKind::PathSiblingModRs, name: "path-sibling-in-mod-rs",
        base: &[("src/a/mod.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/a/mod.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "child.rs"]
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/a/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/a/mod.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &["src/a/mod.rs"], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    // A nested `#[path]` declaration resolves against the nested module
    // directory (`src/parent/m/` here), so a parent-relative value names
    // the flat child. Items move out of the inline module like a recipe.
    Case {
        kind: EditKind::PathNestedFlat, name: "path-nested-flat-child",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    fn helper() -> u32 {
        1
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    #[path = "../child.rs"]
    mod child;
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    // The nested rule generalizes: every enclosing inline module appends
    // one directory segment below the file's stem directory.
    Case {
        kind: EditKind::PathNestedDepth2, name: "path-nested-depth-two",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod a {
    mod b {
        fn helper() -> u32 {
            1
        }
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod a {
    mod b {
        #[path = "../../child.rs"]
        mod child;
    }
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    // In a `mod.rs` parent the nested base is the file's own directory
    // plus the inline chain (no stem segment).
    Case {
        kind: EditKind::PathNestedModRs, name: "path-nested-in-mod-rs",
        base: &[("src/a/mod.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    fn helper() -> u32 {
        1
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/a/mod.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    #[path = "../child.rs"]
    mod child;
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/a/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/a/mod.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    // A crate root (here a tests root) owns no stem directory either:
    // the nested base is the root's directory plus the inline chain.
    Case {
        kind: EditKind::PathNestedTestsRoot, name: "path-nested-in-tests-root",
        base: &[("tests/foo.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    #[test]
    fn works() {
        assert!(true);
    }
}

#[test]
fn stays() {
    assert!(true);
}
"#)],
        head: &[
            ("tests/foo.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    #[path = "../foo/child.rs"]
    mod child;
}

#[test]
fn stays() {
    assert!(true);
}
"#),
            ("tests/foo/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: tests/foo.rs
#[test]
fn works() {
    assert!(true);
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    // An unchanged `#[path]` loader elsewhere in the compared files
    // (the `engine.rs` sibling shape) resolves and is tolerated while
    // an unrelated plain split proves around it.
    Case {
        kind: EditKind::PathLoaderTolerated, name: "unchanged-path-loader-tolerated",
        base: &[("src/discovery/engine.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "inventory_coordinator.rs"]
mod inventory_coordinator;

fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/discovery/engine.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "inventory_coordinator.rs"]
mod inventory_coordinator;

mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/discovery/engine/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    // A sibling `#[path]` value in a plain `foo.rs` file resolves beside
    // the file (never under its stem directory), missing the tied child.
    Case {
        kind: EditKind::PathSiblingFooRsMiss, name: "path-sibling-in-foo-rs-misses",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "child.rs"]
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::WrongDeclForm, ViolationKind::EnvelopeChanged, ViolationKind::ModChanged]),
        allowed: &[AllowedKind::NewFileHeader],
        must_mention: Some("resolves to src/child.rs"),
    },
    // A nested value that resolves into the nested directory instead of
    // the flat child misses the tied file; the detail pins the nested
    // base directory.
    Case {
        kind: EditKind::PathNestedMiss, name: "path-nested-misses-child",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    fn helper() -> u32 {
        1
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    #[path = "child.rs"]
    mod child;
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::WrongDeclForm, ViolationKind::EnvelopeChanged, ViolationKind::ModChanged]),
        allowed: &[AllowedKind::NewFileHeader],
        must_mention: Some("src/parent/m/child.rs"),
    },
    // Nested children take the recipe facade rule: externally visible
    // content without a root re-export narrows root paths.
    // The nested allowlist refuses the moved twin for the missing
    // same-module re-import.
    Case {
        kind: EditKind::PathNestedPub, name: "path-nested-pub-needs-facade",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    pub fn wide() -> u32 {
        1
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    #[path = "../child.rs"]
    mod child;
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub fn wide() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[],
        expect: Expect::Refusal("not provable as pure move: fn `wide` needs a same-module re-import"),
        allowed: &[],
        must_mention: None,
    },
    // Extracting a nested inline module through a nested `#[path]`
    // declaration (the tests-out shape at depth) is not modeled: the
    // declaration validates but the contents do not correspond, so the
    // base inline shell is missing and its item moved nowhere.
    Case {
        kind: EditKind::PathNestedTestsOutShape, name: "path-nested-tests-out-shape",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    mod child {
        fn deep() -> u32 {
            1
        }
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    #[path = "../child.rs"]
    mod child;
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn deep() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::EnvelopeChanged, ViolationKind::Missing]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    // The nested strip pins the whole tail: base `m::deep::helper`
    // against head `shallow::helper` shares the recorded `m` prefix
    // and the pinned length but the tails differ, so the item does
    // not correspond (its envelope changed, the `deep` shell is
    // missing, the new `shallow` shell is module structure outside
    // the recipe forms).
    Case {
        kind: EditKind::PathNestedConfusable, name: "path-nested-confusable-depth",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    mod deep {
        fn helper() -> u32 {
            1
        }
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    #[path = "../child.rs"]
    mod child;
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
mod shallow {
    fn helper() -> u32 {
        1
    }
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::EnvelopeChanged, ViolationKind::Missing, ViolationKind::ModChanged]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    // A file loaded through `#[path]` is mod-rs-like for child
    // ownership: it owns no stem directory. The nested declaration
    // below loads the live `engine/child.rs`, so the moved body in
    // the stem-rule decoy `engine/parent/child.rs` proves nothing:
    // the declaration resolves to the live file (which is not the
    // tied child), the decoy is unnamed, and the helper moved
    // nowhere rustc loads.
    Case {
        kind: EditKind::PathLoadedNestedDecoy, name: "pathloaded-nested-decoy",
        base: &[
            ("src/engine/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    fn helper() -> u32 {
        1
    }
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/engine/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn unrelated_staying() -> u32 {
    2
}

pub fn top() -> u32 {
    3
}
"#),
        ],
        head: &[
            ("src/engine/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    #[path = "../child.rs"]
    mod child;
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/engine/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn unrelated_staying() -> u32 {
    2
}

pub fn top() -> u32 {
    3
}
"#),
            ("src/engine/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/engine/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &["src/engine/parent.rs"],
        expect: Expect::Violations(&[ViolationKind::WrongDeclForm, ViolationKind::ModChanged, ViolationKind::EnvelopeChanged]),
        allowed: &[AllowedKind::NewFileHeader],
        must_mention: Some("not the child src/engine/parent/child.rs"),
    },
    // Crate roots come from package targets, not filename or depth
    // heuristics: a nested workspace integration test is a root and
    // owns no stem directory. The nested declaration loads the live
    // `tests/child.rs`, so the stem-rule decoy proves nothing.
    Case {
        kind: EditKind::NestedWorkspaceTestRoot, name: "nested-workspace-test-root-decoy",
        base: &[
            ("crates/devtools/movecheck/tests/cli.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    fn helper() -> u32 {
        1
    }
}

pub fn top() -> u32 {
    2
}
"#),
            ("crates/devtools/movecheck/tests/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn unrelated_staying() -> u32 {
    2
}

pub fn top() -> u32 {
    3
}
"#),
        ],
        head: &[
            ("crates/devtools/movecheck/tests/cli.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    #[path = "../child.rs"]
    mod child;
}

pub fn top() -> u32 {
    2
}
"#),
            ("crates/devtools/movecheck/tests/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn unrelated_staying() -> u32 {
    2
}

pub fn top() -> u32 {
    3
}
"#),
            ("crates/devtools/movecheck/tests/cli/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/devtools/movecheck/tests/cli.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[],
        expect: Expect::Violations(&[ViolationKind::WrongDeclForm, ViolationKind::ModChanged, ViolationKind::EnvelopeChanged]),
        allowed: &[AllowedKind::NewFileHeader],
        must_mention: Some("not the child crates/devtools/movecheck/tests/cli/child.rs"),
    },
    // `#[path]` on an inline module replaces that module's directory
    // segment: nested declarations join under the value, not the
    // identifier. The declaration below genuinely loads the new
    // child, but outside the recipe's flat directory, so the split
    // reports the wrong form (not a loader refusal).
    Case {
        kind: EditKind::InlinePathLoadsChild, name: "inline-path-loads-child",
        base: &[("src/lib.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "custom"]
mod outer {
    fn helper() -> u32 {
        1
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/lib.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "custom"]
mod outer {
    #[path = "engine/parent.rs"]
    mod parent;
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/custom/engine/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/lib.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[],
        expect: Expect::Violations(&[ViolationKind::WrongDeclForm, ViolationKind::EnvelopeChanged, ViolationKind::HeaderInvalid]),
        allowed: &[],
        must_mention: Some("custom/engine/parent.rs"),
    },
    // rustc opens the joined module path as written: every
    // intermediate directory must contain a file in the tree, or the
    // load fails even when the lexical target exists. The nested
    // declaration below names an existing tied child through a
    // directory with no occupant, so the child is not loadable.
    Case {
        kind: EditKind::NestedUnoccupiedDir, name: "nested-unoccupied-module-dir",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    fn helper() -> u32 {
        1
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    #[path = "../child.rs"]
    mod child;
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[],
        expect: Expect::Violations(&[ViolationKind::WrongDeclForm, ViolationKind::EnvelopeChanged]),
        allowed: &[AllowedKind::NewFileHeader],
        must_mention: Some("has no file in the tree"),
    },
    // A plain declaration with both candidate files present never
    // loads (rustc E0761): the loader is ambiguous, so the whole
    // module graph refuses instead of guessing a target.
    Case {
        kind: EditKind::RefusalPlainAmbiguous, name: "plain-ambiguous-candidates-refused",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    mod x;
}

pub fn top() -> u32 {
    2
}
"#)],
        path_loaded: &[],
        expect: Expect::Refusal("found at both"),
        allowed: &[],
        must_mention: None,
    },
    // A file-backed module declared directly in a block is rejected
    // by rustc unless it carries `#[path]`: the declaration can
    // never load, so the module graph refuses it.
    Case {
        kind: EditKind::RefusalPlainInBlock, name: "plain-mod-in-block-refused",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn f() {
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn f() {
    mod m;
}

pub fn top() -> u32 {
    2
}
"#)],
        path_loaded: &[],
        expect: Expect::Refusal("inside a block"),
        allowed: &[],
        must_mention: None,
    },
    // Module loads form a DAG in rustc: a declaration closing a load
    // cycle can never resolve, so the module graph refuses it.
    // (Round-1 correction, probed against rustc 1.88: the witness
    // first pinned mutual NESTED `..` loads, but those never cycle —
    // rustc joins onto the unnormalized base, so chained `..`
    // segments walk out of the tree (ENOENT), and the single-owner
    // model reports the dual plain-plus-`#[path]` provenance as a
    // conflict instead. Mutual TOP-LEVEL loads genuinely cycle —
    // rustc reports `circular modules: ...` — so the witness pins
    // that shape. The nested-mutual shape is pinned separately by
    // `dual-provenance-refused`.)
    Case {
        kind: EditKind::RefusalCyclicModules, name: "cyclic-modules-refused",
        base: &[
            ("src/a.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "b.rs"]
mod b;

pub fn top() -> u32 {
    2
}
"#),
            ("src/b.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "a.rs"]
mod a;

pub fn top() -> u32 {
    2
}
"#),
        ],
        head: &[
            ("src/a.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "b.rs"]
mod b;

pub fn top() -> u32 {
    2
}
"#),
            ("src/b.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "a.rs"]
mod a;

pub fn top() -> u32 {
    2
}
"#),
        ],
        path_loaded: &[],
        expect: Expect::Refusal("cyclic"),
        allowed: &[],
        must_mention: None,
    },
    // Mutual nested `..` loads are dual provenance, not a cycle (see
    // the `cyclic-modules-refused` correction): each file loads both
    // plainly (its crate parent) and via `#[path]` (its peer), and one
    // ownership cannot serve both bases. rustc loads both positions;
    // the single-owner model refuses once a reached declaration
    // consumes the ambiguous ownership. Harmless duals (nothing
    // joining through ownership) compare instead.
    Case {
        kind: EditKind::RefusalDualProvenance, name: "dual-provenance-refused",
        base: &[
            ("src/a.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    #[path = "../../b.rs"]
    mod b;
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/b.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod n {
    #[path = "../../a.rs"]
    mod a;
}

pub fn top() -> u32 {
    2
}
"#),
        ],
        head: &[
            ("src/a.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    #[path = "../../b.rs"]
    mod b;
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/b.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod n {
    #[path = "../../a.rs"]
    mod a;
}

pub fn top() -> u32 {
    2
}
"#),
        ],
        path_loaded: &[],
        expect: Expect::Refusal("conflicting"),
        allowed: &[],
        must_mention: Some("src/b.rs"),
    },
    // Children stay flat under the root's stem directory even for
    // nested declarations: the natural nested target is misplaced.
    Case {
        kind: EditKind::PathNaturalNested, name: "path-natural-nested-misplaced",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    fn helper() -> u32 {
        1
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    #[path = "child.rs"]
    mod child;
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/m/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::HeaderInvalid, ViolationKind::WrongDeclForm, ViolationKind::EnvelopeChanged]),
        allowed: &[],
        must_mention: Some(r#"#[path = \"child.rs\"]"#),
    },
    // A planted body change inside a `#[path]`-form split is red like
    // any other token change.
    Case {
        kind: EditKind::PathPlantedChange, name: "path-planted-body-change",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "parent/child.rs"]
mod child;

use self::child::*;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
use super::*;

fn helper() -> u32 {
    2
}
"#),
        ],
        path_loaded: &["src/parent.rs"], expect: Expect::Violations(&[ViolationKind::ChangedTokens]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Facade, AllowedKind::Facade],
        must_mention: None,
    },
    // A nested child holds only the facade line: any other new `use`
    // is a change.
    Case {
        kind: EditKind::PathNestedChildUse, name: "path-nested-child-use",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    fn helper() -> u32 {
        1
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    #[path = "../child.rs"]
    mod child;
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
use std::collections::HashMap;

fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::UseChanged]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("not the facade line"),
    },
    // A nested move rebases the module path like a recipe move, so a
    // `super` segment in a moved body refuses.
    Case {
        kind: EditKind::RefusalNestedSuper, name: "nested-super-refused",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    fn helper() -> u32 {
        super::top()
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    #[path = "../child.rs"]
    mod child;
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    super::top()
}
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("super path"),
        allowed: &[],
        must_mention: None,
    },
    // A `#[path]` whose `..` climbs above the repository top has no
    // in-tree target: typed refusal, never a pass.
    Case {
        kind: EditKind::RefusalPathEscape, name: "path-escape-refused",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "../../escape.rs"]
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("escapes"),
        allowed: &[],
        must_mention: None,
    },
    // `#[path]` on an inline module names no file: the position is
    // unresolvable and refuses.
    Case {
        kind: EditKind::RefusalPathOnInline, name: "path-on-inline-refused",
        base: &[("src/a.rs", "pub fn f() -> u32 {\n    1\n}\n")],
        head: &[("src/a.rs", "#[path = \"x.rs\"]\nmod m {\n    pub fn f() -> u32 {\n        1\n    }\n}\n")],
        path_loaded: &[], expect: Expect::Refusal("#[path]"),
        allowed: &[],
        must_mention: None,
    },
    // `#[path]` on a non-module item loads nothing: the position is
    // unresolvable and refuses.
    Case {
        kind: EditKind::RefusalPathOnItem, name: "path-on-item-refused",
        base: &[("src/a.rs", "pub fn f() -> u32 {\n    1\n}\n")],
        head: &[("src/a.rs", "#[path = \"x.rs\"]\npub fn f() -> u32 {\n    1\n}\n")],
        path_loaded: &[], expect: Expect::Refusal("#[path]"),
        allowed: &[],
        must_mention: None,
    },
    // The same declaration name at the top level and inside an inline
    // module are separate scopes: each validates, and the second naming
    // of one file is the duplicate, not a scope collision.
    Case {
        kind: EditKind::PathSameNameTwoScopes, name: "same-decl-name-two-scopes",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
}

fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod n;

mod m {
    #[path = "../n.rs"]
    mod n;
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/n.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::ModChanged]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: Some("duplicate declaration of src/parent/n.rs"),
    },
    // A nested declaration takes the recipe shape even when a root-level
    // inline module of the same name stays: the inline is a different
    // scope, not the extraction source.
    Case {
        kind: EditKind::PathNestedShadowed, name: "nested-decl-shadowed-by-inline",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child {
    fn unrelated() -> u32 {
        0
    }
}

mod m {
    fn helper() -> u32 {
        1
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child {
    fn unrelated() -> u32 {
        0
    }
}

mod m {
    #[path = "../child.rs"]
    mod child;
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    // The nested correspondence strips the declaration's own chain: items
    // from a different inline module do not correspond to the child.
    Case {
        kind: EditKind::PathNestedWrongInline, name: "path-nested-wrong-inline",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
}

mod other {
    fn helper() -> u32 {
        1
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    #[path = "../child.rs"]
    mod child;
}

mod other {
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::EnvelopeChanged]),
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    // An escaping `#[path]` refuses even when its loader is unchanged and
    // the move around it is pure.
    Case {
        kind: EditKind::RefusalPathEscapeStays, name: "path-escape-in-unchanged-loader",
        base: &[
            ("src/lib.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "../../escape.rs"]
mod loaded;
"#),
            ("src/loaded.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#),
        ],
        head: &[
            ("src/lib.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "../../escape.rs"]
mod loaded;
"#),
            ("src/loaded.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/loaded/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/loaded.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("escapes"),
        allowed: &[],
        must_mention: None,
    },
    // A malformed `#[path]` refuses even when its loader is unchanged.
    Case {
        kind: EditKind::RefusalMalformedStays, name: "path-malformed-in-unchanged-loader",
        base: &[
            ("src/lib.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = 42]
mod loaded;
"#),
            ("src/loaded.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#),
        ],
        head: &[
            ("src/lib.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = 42]
mod loaded;
"#),
            ("src/loaded.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/loaded/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/loaded.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("malformed #[path] (non-string)"),
        allowed: &[],
        must_mention: None,
    },
    // A duplicated `#[path]` refuses even when its loader is unchanged.
    Case {
        kind: EditKind::RefusalDupStays, name: "path-dup-in-unchanged-loader",
        base: &[
            ("src/lib.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "a.rs"]
#[path = "b.rs"]
mod loaded;
"#),
            ("src/loaded.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#),
        ],
        head: &[
            ("src/lib.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "a.rs"]
#[path = "b.rs"]
mod loaded;
"#),
            ("src/loaded.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/loaded/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/loaded.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("duplicated #[path]"),
        allowed: &[],
        must_mention: None,
    },
    // An empty `#[path]` refuses even when its loader is unchanged.
    Case {
        kind: EditKind::RefusalEmptyStays, name: "path-empty-in-unchanged-loader",
        base: &[
            ("src/lib.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = ""]
mod loaded;
"#),
            ("src/loaded.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn helper() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#),
        ],
        head: &[
            ("src/lib.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = ""]
mod loaded;
"#),
            ("src/loaded.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/loaded/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/loaded.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("malformed #[path] (empty)"),
        allowed: &[],
        must_mention: None,
    },
    // A `#[path]` shape inside macro invocation tokens may expand to a
    // loader at an unprovable position: it refuses.
    Case {
        kind: EditKind::RefusalPathInMacro, name: "path-in-macro-refused",
        base: &[("src/a.rs", "pub fn f() -> u32 {\n    1\n}\n")],
        head: &[("src/a.rs", "my_macro! {\n    #[path = \"x.rs\"]\n    mod hidden;\n}\n\npub fn f() -> u32 {\n    1\n}\n")],
        path_loaded: &[], expect: Expect::Refusal("#[path]"),
        allowed: &[],
        must_mention: None,
    },
    // A plain-crate-root extraction needs `#[path]` exactly like a
    // recipe split: a plain declaration resolves beside the root
    // (rustc E0583), never under the stem directory (ember F1).
    Case {
        kind: EditKind::WrongFormPlainInRoot, name: "plain-crate-root-tests-out-plain-refused",
        base: &[("src/lib.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child {
    fn helper() -> u32 {
        1
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/lib.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/lib/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/lib.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[],
        expect: Expect::Violations(&[
            ViolationKind::EnvelopeChanged,
            ViolationKind::Missing,
            ViolationKind::WrongDeclForm,
        ]),
        allowed: &[AllowedKind::NewFileHeader],
        must_mention: Some(r#"expected #[path = \"lib/child.rs\"] mod child;"#),
    },
    // The `#[path]` twin of the refused plain extraction: rustc loads
    // the stem child, so the proof grants it (ember F1).
    Case {
        kind: EditKind::TestsOutPathForm, name: "plain-crate-root-tests-out-path-proves",
        base: &[("src/lib.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child {
    fn helper() -> u32 {
        1
    }
}

pub fn top() -> u32 {
    2
}
"#)],
        head: &[
            ("src/lib.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "lib/child.rs"]
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/lib/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/lib.rs
fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::TestsOut, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    // A `pub(super)`-to-`pub(in …)` widening under an inline-`#[path]`-
    // substituted ancestor is unprovable: the filename segments name a
    // module rustc rejects (E0433), and the true chain is substituted,
    // so the parent proof refuses instead of granting (ember F2).
    Case {
        kind: EditKind::RefusalVisPubInUnprovable, name: "vis-pub-in-substituted-ancestor-refused",
        base: &[
            ("src/lib.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "engine"]
pub mod renamed {
    pub mod parent;
}
"#),
            ("src/engine/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child {
    pub(super) fn secret() -> u32 {
        1
    }
}
"#),
        ],
        head: &[
            ("src/lib.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "engine"]
pub mod renamed {
    pub mod parent;
}
"#),
            ("src/engine/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;
"#),
            ("src/engine/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/engine/parent.rs
use super::*;

pub(in crate::engine) fn secret() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("cannot prove the parent module"),
        allowed: &[],
        must_mention: None,
    },
    // The true-path twin of the substituted-ancestor refusal: the
    // chain is still substituted, so even the correct `pub(in …)`
    // path is unprovable and refuses (ember F2).
    Case {
        kind: EditKind::RefusalVisPubInUnprovable, name: "vis-pub-in-substituted-ancestor-true-path",
        base: &[
            ("src/lib.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "engine"]
pub mod renamed {
    pub mod parent;
}
"#),
            ("src/engine/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child {
    pub(super) fn secret() -> u32 {
        1
    }
}
"#),
        ],
        head: &[
            ("src/lib.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[path = "engine"]
pub mod renamed {
    pub mod parent;
}
"#),
            ("src/engine/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;
"#),
            ("src/engine/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/engine/parent.rs
use super::*;

pub(in crate::renamed) fn secret() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Refusal("cannot prove the parent module"),
        allowed: &[],
        must_mention: None,
    },
    // Duplicate identical items across files (one stays, one moves):
    // both match orders consume the same set, so the verdict is
    // order-neutral (ember F3 pin).
    Case {
        kind: EditKind::IdenticalFnsAcrossFiles, name: "identical-fns-same-and-moved",
        base: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn dup() -> u32 {
    1
}

pub fn top() -> u32 {
    2
}
"#),
            ("src/other.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn dup() -> u32 {
    1
}
"#),
        ],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;

pub fn top() -> u32 {
    2
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
fn dup() -> u32 {
    1
}
"#),
            ("src/other.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
fn dup() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader],
        must_mention: None,
    },
    // A chain-1 extraction whose head names the FILE's parent: base
    // `pub(super)` inside the inline module is `crate::parent`, so
    // `pub(in crate)` widens and must not grant.
    Case {
        kind: EditKind::VisSuperToPubIn, name: "chain-one-extraction-file-parent-widened",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child {
    pub(super) fn secret() -> u32 {
        1
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub(in crate) fn secret() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::Violations(&[ViolationKind::VisibilityWidened]),
        allowed: &[AllowedKind::TestsOut, AllowedKind::NewFileHeader],
        must_mention: Some("pub(super) -> pub(in crate)"),
    },
    // The true-path twin: `pub(in crate::parent)` equals the base
    // denotation, so the extraction grants.
    Case {
        kind: EditKind::VisSuperToPubIn, name: "chain-one-extraction-true-parent-proves",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child {
    pub(super) fn secret() -> u32 {
        1
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod child;
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub(in crate::parent) fn secret() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::TestsOut, AllowedKind::NewFileHeader, AllowedKind::Visibility],
        must_mention: None,
    },
    // A facade in the declaration module cannot recreate a path from
    // anywhere else: the root `pub fn helper` loses its public path
    // and the move refuses.
    Case {
        kind: EditKind::NestedOutsideModule, name: "nested-outside-module-pub-refused",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn helper() -> u32 {
    1
}

pub mod m {}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub mod m {
    #[path = "../child.rs"]
    mod child;
    pub use self::child::helper;
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[],
        expect: Expect::Refusal("not provable as pure move: fn `helper` moved from outside the declaration module"),
        allowed: &[],
        must_mention: None,
    },
    // `pub(crate)` twin of the case above: same outside-module refusal.
    Case {
        kind: EditKind::NestedOutsideModule, name: "nested-outside-module-crate-refused",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub(crate) fn helper() -> u32 {
    1
}

pub mod m {}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub mod m {
    #[path = "../child.rs"]
    mod child;
    pub(crate) use self::child::helper;
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub(crate) fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[],
        expect: Expect::Refusal("not provable as pure move: fn `helper` moved from outside the declaration module"),
        allowed: &[],
        must_mention: None,
    },
    // Glob twin of the case above: a wrong-module glob covers nothing.
    Case {
        kind: EditKind::NestedOutsideModule, name: "nested-outside-module-glob-refused",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn helper() -> u32 {
    1
}

pub mod m {}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub mod m {
    #[path = "../child.rs"]
    mod child;
    pub use self::child::*;
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[],
        expect: Expect::Refusal("not provable as pure move: fn `helper` moved from outside the declaration module"),
        allowed: &[],
        must_mention: None,
    },
    // Removing `String` from `m` rebinds the unchanged caller through
    // the prelude; without a same-module re-import the move refuses.
    Case {
        kind: EditKind::NestedNeedsReimport, name: "nested-needs-reimport-prelude-refused",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    struct String;
    pub fn caller() -> usize {
        core::mem::size_of::<String>()
    }
}

pub fn entry() -> usize {
    m::caller()
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    #[path = "../child.rs"]
    mod child;
    pub fn caller() -> usize {
        core::mem::size_of::<String>()
    }
}

pub fn entry() -> usize {
    m::caller()
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub(super) struct String;
"#),
        ],
        path_loaded: &[],
        expect: Expect::Refusal("not provable as pure move: struct `String` needs a same-module re-import"),
        allowed: &[],
        must_mention: None,
    },
    // Glob-import twin of the case above: the residual caller rebinds
    // through the pre-existing glob instead of the prelude.
    Case {
        kind: EditKind::NestedNeedsReimport, name: "nested-needs-reimport-glob-refused",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    fn helper() -> u32 {
        1
    }
    use super::shadow::*;
    pub fn caller() -> u32 {
        helper()
    }
}

mod shadow {
    pub fn helper() -> u32 {
        0
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    #[path = "../child.rs"]
    mod child;
    use super::shadow::*;
    pub fn caller() -> u32 {
        helper()
    }
}

mod shadow {
    pub fn helper() -> u32 {
        0
    }
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub(super) fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[],
        expect: Expect::Refusal("not provable as pure move: fn `helper` needs a same-module re-import"),
        allowed: &[],
        must_mention: None,
    },
    // Inherent members resolve through their type, never the module
    // namespace, so no covering import can name them: refused.
    Case {
        kind: EditKind::NestedInherentMember, name: "nested-inherent-member-refused",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    struct Foo;
    impl Foo {
        fn method() -> u32 {
            1
        }
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    #[path = "../child.rs"]
    mod child;
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub(super) struct Foo;
impl Foo {
    fn method() -> u32 {
        1
    }
}
"#),
        ],
        path_loaded: &[],
        expect: Expect::Refusal("not provable as pure move: inherent member `Foo::method` cannot be re-imported into its base module"),
        allowed: &[],
        must_mention: None,
    },
    // Extern members likewise cannot be re-imported by name: refused.
    Case {
        kind: EditKind::NestedExternMember, name: "nested-extern-member-refused",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    extern "C" {
        fn foreign() -> u32;
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    #[path = "../child.rs"]
    mod child;
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
extern "C" {
    fn foreign() -> u32;
}
"#),
        ],
        path_loaded: &[],
        expect: Expect::Refusal("not provable as pure move: extern member `foreign` cannot be re-imported into its base module"),
        allowed: &[],
        must_mention: None,
    },
    // A carried `use` twins across the nested boundary, but imports
    // are scope-sensitive in ways no import restores: refused.
    Case {
        kind: EditKind::NestedCarriedUse, name: "nested-carried-use-refused",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    use std::collections::HashMap;
    fn helper() -> u32 {
        1
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    #[path = "../child.rs"]
    mod child;
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
use std::collections::HashMap;

pub(super) fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[],
        expect: Expect::Refusal("is outside the nested allowlist"),
        allowed: &[],
        must_mention: None,
    },
    // A public trait with no covering import: downstream users of the
    // trait path break, so the member twin refuses.
    Case {
        kind: EditKind::NestedTraitNoImport, name: "nested-trait-no-import-refused",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    pub trait T {
        fn method() -> u32;
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    #[path = "../child.rs"]
    mod child;
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub trait T {
    fn method() -> u32;
}
"#),
        ],
        path_loaded: &[],
        expect: Expect::Refusal("needs a same-module re-import"),
        allowed: &[],
        must_mention: None,
    },
    // The healthy control: the prelude move with the original-scope
    // re-import keeps the caller's binding and stays move-only.
    Case {
        kind: EditKind::NestedReimportHealthy, name: "nested-reimport-healthy-stays",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    struct String;
    pub fn caller() -> usize {
        core::mem::size_of::<String>()
    }
}

pub fn entry() -> usize {
    m::caller()
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    #[path = "../child.rs"]
    mod child;
    use self::child::String;
    pub fn caller() -> usize {
        core::mem::size_of::<String>()
    }
}

pub fn entry() -> usize {
    m::caller()
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub(super) struct String;
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Visibility, AllowedKind::RootHelperImport],
        must_mention: None,
    },
    // A public item from inside the declaration module with an exact
    // same-module named import restores its path and stays move-only.
    Case {
        kind: EditKind::NestedPubNamedImport, name: "nested-pub-named-import-stays",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    pub fn helper() -> u32 {
        1
    }
    pub fn caller() -> u32 {
        helper()
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    #[path = "../child.rs"]
    mod child;
    pub use self::child::helper;
    pub fn caller() -> u32 {
        helper()
    }
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::RootHelperImport],
        must_mention: None,
    },
    // A public trait with an exact same-module glob: the trait name
    // rebinds and its members ride it, staying move-only.
    Case {
        kind: EditKind::NestedTraitGlob, name: "nested-trait-glob-stays",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    pub trait T {
        fn method() -> u32;
    }
    pub fn caller() -> u32 {
        0
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    #[path = "../child.rs"]
    mod child;
    pub use self::child::*;
    pub fn caller() -> u32 {
        0
    }
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub trait T {
    fn method() -> u32;
}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Facade],
        must_mention: None,
    },
    // An empty impl twins with its type and rides: no names, no gate.
    Case {
        kind: EditKind::NestedEmptyImplRides, name: "nested-empty-impl-rides",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    struct Foo;
    impl Foo {}
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    #[path = "../child.rs"]
    mod child;
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub(super) struct Foo;
impl Foo {}
"#),
        ],
        path_loaded: &[], expect: Expect::MoveOnly,
        allowed: &[AllowedKind::RecipeModule, AllowedKind::NewFileHeader, AllowedKind::Visibility],
        must_mention: None,
    },
    // A `pub(in …)`-visible import inside the nested declaring module
    // is not proven visible there, so the move refuses (false red).
    Case {
        kind: EditKind::NestedPubInImport, name: "nested-pubin-import-refused",
        base: &[("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    pub(in crate::parent::m) fn helper() -> u32 {
        1
    }
    pub fn caller() -> u32 {
        helper()
    }
}
"#)],
        head: &[
            ("src/parent.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod m {
    #[path = "../child.rs"]
    mod child;
    pub(in crate::parent::m) use self::child::helper;
    pub fn caller() -> u32 {
        helper()
    }
}
"#),
            ("src/parent/child.rs", r#"// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/parent.rs
pub(in crate::parent::m) fn helper() -> u32 {
    1
}
"#),
        ],
        path_loaded: &[],
        expect: Expect::Refusal("helper import of helper from child child is not visible in src/parent.rs"),
        allowed: &[],
        must_mention: None,
    },
];

/// Crate-shape context per corpus case: corpus files are compared
/// fragments, so each case declares which compared files are crate
/// roots (ownership-owning), which of those are test-kind, and stem
/// overrides. Everything unclaimed defaults to a plain module reached
/// from a generated parent (see [`case_graph`]).
struct ModuleContext {
    /// Case name this row applies to.
    name: &'static str,
    /// Compared files that are crate roots on the sides carrying them.
    roots: &'static [&'static str],
    /// Test-kind roots (a subset of `roots`).
    test_roots: &'static [&'static str],
    /// Compared files to stem even under another file's child dir.
    force_stems: &'static [&'static str],
    /// Compared files to never stem (path-loaded elsewhere).
    force_unstemmed: &'static [&'static str],
    /// Uncompared tree files (occupancy/existence only, never
    /// parsed): the occupants nested `#[path]` bases assume. A case
    /// without the occupant its nested loads walk through is barren
    /// and its nested children do not load (probe P15).
    occupants: &'static [&'static str],
}

/// The context rows. Most cases need none: the default stems every
/// compared file no loader claims. A row is required exactly when a
/// compared file is a root (its plain declarations resolve beside
/// it, not under its stem) or the default would mis-stem a load.
const MODULE_CONTEXTS: &[ModuleContext] = &[
    ModuleContext {
        name: "inline-path-loads-child",
        roots: &["src/lib.rs"],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &[],
    },
    ModuleContext {
        name: "nested-workspace-test-root-decoy",
        roots: &["crates/devtools/movecheck/tests/cli.rs"],
        test_roots: &["crates/devtools/movecheck/tests/cli.rs"],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["crates/devtools/movecheck/tests/m/occupant.rs"],
    },
    ModuleContext {
        name: "pathloaded-nested-decoy",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/engine/m/occupant.rs"],
    },
    ModuleContext {
        name: "plain-crate-root-split-needs-path",
        roots: &["src/lib.rs"],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &[],
    },
    ModuleContext {
        name: "plain-crate-root-tests-out-plain-refused",
        roots: &["src/lib.rs"],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &[],
    },
    ModuleContext {
        name: "plain-crate-root-tests-out-path-proves",
        roots: &["src/lib.rs"],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &[],
    },
    ModuleContext {
        name: "vis-pub-in-substituted-ancestor-refused",
        roots: &["src/lib.rs"],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &[],
    },
    ModuleContext {
        name: "vis-pub-in-substituted-ancestor-true-path",
        roots: &["src/lib.rs"],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &[],
    },
    ModuleContext {
        name: "vis-pub-super-to-exact-nested-path",
        roots: &["src/lib.rs"],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &[],
    },
    ModuleContext {
        name: "facade-pin-exact",
        roots: &["src/lib.rs"],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &[],
    },
    ModuleContext {
        name: "facade-named-pin-exact",
        roots: &["src/lib.rs"],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &[],
    },
    ModuleContext {
        name: "pub-in-crate-for-nested-root",
        roots: &["src/lib.rs"],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &[],
    },
    ModuleContext {
        name: "vis-pub-in-narrower-path",
        roots: &["src/lib.rs"],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &[],
    },
    ModuleContext {
        name: "vis-pub-in-loaded-ancestor-refused",
        roots: &["src/lib.rs"],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &[],
    },
    ModuleContext {
        name: "split-of-tests-crate-root",
        roots: &["tests/foo.rs"],
        test_roots: &["tests/foo.rs"],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &[],
    },
    ModuleContext {
        name: "tests-out-from-tests-root-needs-path",
        roots: &["tests/foo.rs"],
        test_roots: &["tests/foo.rs"],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &[],
    },
    ModuleContext {
        name: "duplicate-target-two-decl-names",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/parent/m/occupant.rs"],
    },
    ModuleContext {
        name: "child-outside-root-directory",
        roots: &["tests/foo.rs"],
        test_roots: &["tests/foo.rs"],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &[],
    },
    ModuleContext {
        name: "plain-decl-in-tests-root",
        roots: &["tests/foo.rs"],
        test_roots: &["tests/foo.rs"],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &[],
    },
    ModuleContext {
        name: "crates-tests-root-uses-path",
        roots: &["crates/discover/tests/cli.rs"],
        test_roots: &["crates/discover/tests/cli.rs"],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &[],
    },
    ModuleContext {
        name: "vis-pub-in-tests-root",
        roots: &["tests/foo.rs"],
        test_roots: &["tests/foo.rs"],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &[],
    },
    ModuleContext {
        name: "nested-test-child-explicit-path",
        roots: &["tests/foo.rs"],
        test_roots: &["tests/foo.rs"],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &[],
    },
    ModuleContext {
        name: "path-nested-in-tests-root",
        roots: &["tests/foo.rs"],
        test_roots: &["tests/foo.rs"],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["tests/m/occupant.rs"],
    },
    ModuleContext {
        name: "path-nested-flat-child",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/parent/m/occupant.rs"],
    },
    ModuleContext {
        name: "path-nested-depth-two",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/parent/a/b/occupant.rs"],
    },
    ModuleContext {
        name: "vis-path-nested-strip-depth1-exact",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/parent/m/occupant.rs"],
    },
    ModuleContext {
        name: "vis-path-nested-strip-depth2-exact",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/parent/a/b/occupant.rs"],
    },
    ModuleContext {
        name: "vis-path-nested-strip-depth1-residual-is-widening",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/parent/m/occupant.rs"],
    },
    ModuleContext {
        name: "vis-path-nested-strip-depth2-residual-is-widening",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/parent/a/b/occupant.rs"],
    },
    ModuleContext {
        name: "vis-path-nested-same-chain-no-strip-is-widening",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/parent/n/occupant.rs"],
    },
    ModuleContext {
        name: "vis-path-nested-strip-toplevel-narrows",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/parent/m/occupant.rs"],
    },
    ModuleContext {
        name: "vis-path-nested-strip-impl-member-outside",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/parent/m/occupant.rs"],
    },
    ModuleContext {
        name: "vis-path-nested-strip-extern-outside",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/parent/m/occupant.rs"],
    },
    ModuleContext {
        name: "facade-nested-inner-named",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/parent/m/occupant.rs"],
    },
    ModuleContext {
        name: "facade-nested-inner-glob",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/parent/m/occupant.rs"],
    },
    ModuleContext {
        name: "facade-nested-wrong-root-named",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/parent/m/occupant.rs"],
    },
    ModuleContext {
        name: "facade-nested-wrong-root-glob",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/parent/m/occupant.rs"],
    },
    ModuleContext {
        name: "facade-nested-wrong-inline-named",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/parent/m/occupant.rs"],
    },
    ModuleContext {
        name: "facade-nested-wrong-inline-glob",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/parent/m/occupant.rs"],
    },
    ModuleContext {
        name: "vis-path-nested-strip-field-outside",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/parent/m/occupant.rs"],
    },
    ModuleContext {
        name: "vis-pub-super-to-exact-nested-decl-path",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/parent/m/occupant.rs"],
    },
    ModuleContext {
        name: "path-nested-in-mod-rs",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/a/m/occupant.rs"],
    },
    ModuleContext {
        name: "nested-decl-shadowed-by-inline",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/parent/m/occupant.rs"],
    },
    ModuleContext {
        name: "path-nested-pub-needs-facade",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/parent/m/occupant.rs"],
    },
    ModuleContext {
        name: "path-nested-tests-out-shape",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/parent/m/occupant.rs"],
    },
    ModuleContext {
        name: "path-nested-confusable-depth",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/parent/m/occupant.rs"],
    },
    ModuleContext {
        name: "path-nested-child-use",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/parent/m/occupant.rs"],
    },
    ModuleContext {
        name: "nested-super-refused",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/parent/m/occupant.rs"],
    },
    ModuleContext {
        name: "same-decl-name-two-scopes",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/parent/m/occupant.rs"],
    },
    ModuleContext {
        name: "path-nested-wrong-inline",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/parent/m/occupant.rs"],
    },
    // The witness pins ambiguity by existence: both plain
    // candidates ride as uncompared tree files (content never
    // matters — the loader refuses before reading either).
    ModuleContext {
        name: "plain-ambiguous-candidates-refused",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/parent/m/x.rs", "src/parent/m/x/mod.rs"],
    },
    ModuleContext {
        name: "testsout-super-group-resolvable-unused",
        roots: &["src/lib.rs"],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &[],
    },
    ModuleContext {
        name: "testsout-super-group-crate-root-refused",
        roots: &["src/lib.rs"],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &[],
    },
    ModuleContext {
        name: "nested-outside-module-pub-refused",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/parent/m/occupant.rs"],
    },
    ModuleContext {
        name: "nested-outside-module-crate-refused",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/parent/m/occupant.rs"],
    },
    ModuleContext {
        name: "nested-outside-module-glob-refused",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/parent/m/occupant.rs"],
    },
    ModuleContext {
        name: "nested-needs-reimport-prelude-refused",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/parent/m/occupant.rs"],
    },
    ModuleContext {
        name: "nested-needs-reimport-glob-refused",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/parent/m/occupant.rs"],
    },
    ModuleContext {
        name: "nested-inherent-member-refused",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/parent/m/occupant.rs"],
    },
    ModuleContext {
        name: "nested-extern-member-refused",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/parent/m/occupant.rs"],
    },
    ModuleContext {
        name: "nested-carried-use-refused",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/parent/m/occupant.rs"],
    },
    ModuleContext {
        name: "nested-trait-no-import-refused",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/parent/m/occupant.rs"],
    },
    ModuleContext {
        name: "nested-reimport-healthy-stays",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/parent/m/occupant.rs"],
    },
    ModuleContext {
        name: "nested-pub-named-import-stays",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/parent/m/occupant.rs"],
    },
    ModuleContext {
        name: "nested-trait-glob-stays",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/parent/m/occupant.rs"],
    },
    ModuleContext {
        name: "nested-empty-impl-rides",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/parent/m/occupant.rs"],
    },
    ModuleContext {
        name: "nested-pubin-import-refused",
        roots: &[],
        test_roots: &[],
        force_stems: &[],
        force_unstemmed: &[],
        occupants: &["src/parent/m/occupant.rs"],
    },
];

/// Generated parent file name: sorts after every plausible case file
/// (byte order), so natural refusals always precede generated ones.
const GENERATED_ROOT: &str = "zzz_movecase_root.rs";

/// The module graph of one case side: case files plus generated
/// context (a `#[path]`-declaring parent per directory holding
/// `path_loaded` claims, plain-declaring parents for default stems),
/// built in two passes (natural loads first, so generated stems never
/// shadow a case-visible loader).
fn case_graph(
    case: &Case,
    files: &[FileContent],
    rev: &str,
) -> Result<ModuleGraph, p11scope_movecheck::MoveError> {
    let context = MODULE_CONTEXTS.iter().find(|row| row.name == case.name);
    // Every context and `path_loaded` entry must name a case file on
    // some side (typo catch); each side filters by presence.
    let entries: Vec<&&str> = context
        .map(|row| {
            row.roots
                .iter()
                .chain(row.test_roots)
                .chain(row.force_stems)
                .chain(row.force_unstemmed)
                .collect()
        })
        .unwrap_or_default();
    for claimed in entries.into_iter().chain(case.path_loaded.iter()) {
        let on_base = case.base.iter().any(|(rel, _)| rel == claimed);
        let on_head = case.head.iter().any(|(rel, _)| rel == claimed);
        assert!(
            on_base || on_head,
            "case {}: `{claimed}` names no case file",
            case.name
        );
    }
    side_graph(case.name, case.path_loaded, files, rev, context)
}

/// Options over bare file sets (ad-hoc tests): default context, no
/// loaded claims.
fn bare_opts(base: &[FileContent], head: &[FileContent]) -> VerifyOptions {
    let base_graph = side_graph("adhoc-test", &[], base, "base", None).unwrap();
    let head_graph = side_graph("adhoc-test", &[], head, "head", None).unwrap();
    VerifyOptions {
        base_rev: "base".to_owned(),
        head_rev: "head".to_owned(),
        base_graph,
        head_graph,
        scope_files: Vec::new(),
    }
}

/// One case side's graph inputs: pass-B sources (case files plus
/// generated claim loaders and stem parents), uncompared tree files,
/// and explicit roots, with pass A already built (stems derive from
/// it). The oracle materializes these verbatim, so rustc compiles
/// exactly what the resolver resolved.
struct SideInputs {
    sources: Vec<(String, String)>,
    extra: Vec<String>,
    roots: HashSet<String>,
    test_roots: HashSet<String>,
    pass_a: Result<ModuleGraph, p11scope_movecheck::MoveError>,
}

fn side_inputs(
    name: &str,
    loaded_claims: &[&str],
    files: &[FileContent],
    rev: &str,
    context: Option<&ModuleContext>,
) -> Result<SideInputs, p11scope_movecheck::MoveError> {
    use p11scope_movecheck::MoveError;
    let present: HashSet<&str> = files.iter().map(|file| file.rel.as_str()).collect();
    let mut roots: HashSet<String> = HashSet::new();
    let mut test_roots: HashSet<String> = HashSet::new();
    if let Some(context) = context {
        for root in context.roots {
            if present.contains(root) {
                roots.insert((*root).to_owned());
            }
        }
        for root in context.test_roots {
            if present.contains(root) {
                if !roots.contains(*root) {
                    return Err(MoveError::Unsupported {
                        file: format!("{rev}:{root}"),
                        line: 0,
                        kind: format!("declared test root `{root}` is not a crate root"),
                    });
                }
                test_roots.insert((*root).to_owned());
            }
        }
    }
    let mut loaded: HashSet<String> = HashSet::new();
    for claimed in loaded_claims {
        if present.contains(claimed) {
            loaded.insert((*claimed).to_owned());
        }
    }
    for rel in files.iter().map(|file| file.rel.as_str()) {
        assert!(
            !rel.ends_with(GENERATED_ROOT),
            "case {name}: {rel} collides with the generated parent name"
        );
    }
    let mut sources: Vec<(String, String)> = files
        .iter()
        .map(|file| (file.rel.clone(), file.text.clone()))
        .collect();
    // Pass A inputs: case files plus `#[path]`-declaring parents for
    // the loaded claims (one per directory).
    let mut loaded_parents: Vec<(String, String)> = Vec::new();
    let mut by_dir: std::collections::BTreeMap<&str, Vec<&str>> = std::collections::BTreeMap::new();
    for claimed in &loaded {
        let dir = parent_dir(claimed);
        by_dir.entry(dir).or_default().push(claimed);
    }
    for (dir, claims) in &by_dir {
        let mut text = String::new();
        let mut used: HashSet<String> = HashSet::new();
        for claimed in claims {
            let base = claimed.rsplit('/').next().unwrap_or(claimed);
            let stem = base.strip_suffix(".rs").unwrap_or(base);
            // `#[path]` names the module freely: `mod.rs` takes its
            // directory's name (a bare `mod` is no ident), and a
            // second claim on one name takes a suffixed one.
            let mut candidate = if base == "mod.rs" {
                dir.rsplit('/').next().unwrap_or_default().to_owned()
            } else {
                stem.to_owned()
            };
            if candidate.is_empty() || !is_module_ident(&candidate) {
                candidate = format!("loaded_{}", used.len());
            }
            while used.contains(&candidate) {
                candidate.push('_');
            }
            assert!(
                is_module_ident(&candidate),
                "case {name}: path_loaded `{claimed}` has no module name"
            );
            used.insert(candidate.clone());
            text.push_str(&format!("#[path = \"{base}\"]\nmod {candidate};\n"));
        }
        let rel = if dir.is_empty() {
            GENERATED_ROOT.to_owned()
        } else {
            format!("{dir}/{GENERATED_ROOT}")
        };
        roots.insert(rel.clone());
        loaded_parents.push((rel, text));
    }
    sources.extend(loaded_parents.iter().cloned());
    let symlinks = HashSet::new();
    // Declared occupants ride both passes as uncompared tree files
    // (no typo check: they name no case file by design).
    let extra: Vec<String> = context
        .map(|row| row.occupants.iter().map(|rel| (*rel).to_owned()).collect())
        .unwrap_or_default();
    let pass_a = build_graph(&GraphInput {
        sources: &sources,
        extra_paths: &extra,
        symlinks: &symlinks,
        explicit_roots: &roots,
        explicit_test_roots: &test_roots,
        rev,
    });
    // Default stems: compared `.rs` files pass A leaves unreached
    // and under no other compared file's child dir (plausibly its
    // child) — unless a row forces the stem on or off. A live
    // `#[path]` edge never meets a scaffolding stem: files decide in
    // sorted order, and a file targeted by an already-live loader
    // stays unstemmed (its loader reaches it in pass B). Liveness
    // propagates through pass-A `#[path]` edges regardless of the
    // decision, so chains skip transitively while mutual targets
    // stem the first file and expose the cycle.
    let empty_graph = ModuleGraph::default();
    let visible = pass_a.as_ref().unwrap_or(&empty_graph);
    let loaders = visible.path_target_loaders();
    let mut targets_of: std::collections::HashMap<&str, Vec<&str>> =
        std::collections::HashMap::new();
    for (target, files) in &loaders {
        for loader in files {
            targets_of
                .entry(loader.as_str())
                .or_default()
                .push(target.as_str());
        }
    }
    // Attributed so a file never counts its own child dir: a
    // `mod.rs`'s child dir is its own directory, and counting it
    // would leave every plain `mod.rs` unstemmed.
    let child_dirs: Vec<(String, &str)> = files
        .iter()
        .filter(|file| file.rel.ends_with(".rs"))
        .map(|file| (r3_child_dir(&file.rel), file.rel.as_str()))
        .collect();
    let under_child_dir = |rel: &str| {
        child_dirs
            .iter()
            .any(|(dir, src)| *src != rel && !dir.is_empty() && rel.starts_with(dir.as_str()))
    };
    let mut live: HashSet<String> = HashSet::new();
    for file in files {
        if visible.is_reached(file.rel.as_str()) {
            live.insert(file.rel.clone());
        }
    }
    live.extend(roots.iter().cloned());
    live.extend(test_roots.iter().cloned());
    let mut stems: Vec<&str> = Vec::new();
    let mut rels: Vec<&str> = files
        .iter()
        .filter(|file| file.rel.ends_with(".rs"))
        .map(|file| file.rel.as_str())
        .collect();
    rels.sort();
    for rel in rels {
        let forced_on = context.is_some_and(|row| row.force_stems.contains(&rel));
        let forced_off = context.is_some_and(|row| row.force_unstemmed.contains(&rel));
        if forced_off || roots.contains(rel) || test_roots.contains(rel) || loaded.contains(rel) {
            continue;
        }
        // Forced stems bypass the child-dir and live-loader skips
        // (that is what forcing is for); reached files resolve
        // already, so a second scaffolding loader would only
        // conflict.
        if visible.is_reached(rel) {
            live.insert(rel.to_owned());
            if let Some(targets) = targets_of.get(rel) {
                live.extend(targets.iter().map(|target| (*target).to_owned()));
            }
            continue;
        }
        if !forced_on && under_child_dir(rel) {
            // Assumed pass-B-reached by the child's premise:
            // liveness propagates to its named targets.
            live.insert(rel.to_owned());
            if let Some(targets) = targets_of.get(rel) {
                live.extend(targets.iter().map(|target| (*target).to_owned()));
            }
            continue;
        }
        if !forced_on
            && loaders
                .get(rel)
                .is_some_and(|found| found.iter().any(|loader| live.contains(loader)))
        {
            live.insert(rel.to_owned());
            if let Some(targets) = targets_of.get(rel) {
                live.extend(targets.iter().map(|target| (*target).to_owned()));
            }
            continue;
        }
        live.insert(rel.to_owned());
        if let Some(targets) = targets_of.get(rel) {
            live.extend(targets.iter().map(|target| (*target).to_owned()));
        }
        stems.push(rel);
    }
    // A plain declaration loads `{dir}/{name}.rs` or
    // `{dir}/{name}/mod.rs`: ordinary stems declare from their own
    // directory, while a `mod.rs` stem declares its directory's name
    // from the parent directory (a bare `mod mod;` is no ident). A
    // top-level `mod.rs` has no plain loader, so it stays unreached
    // and compares through the generic matcher.
    let mut by_dir: std::collections::BTreeMap<&str, Vec<String>> =
        std::collections::BTreeMap::new();
    for stem in &stems {
        let dir = parent_dir(stem);
        let base = stem.rsplit('/').next().unwrap_or(stem);
        let (decl_dir, decl_name) = if base == "mod.rs" {
            if dir.is_empty() {
                continue;
            }
            (
                parent_dir(dir),
                dir.rsplit('/').next().unwrap_or(dir).to_owned(),
            )
        } else {
            (dir, base.strip_suffix(".rs").unwrap_or(base).to_owned())
        };
        assert!(
            is_module_ident(&decl_name),
            "case {name}: stem `{stem}` has no module name"
        );
        let entry = by_dir.entry(decl_dir).or_default();
        if !entry.contains(&decl_name) {
            entry.push(decl_name);
        }
    }
    for (dir, dir_stems) in &by_dir {
        let mut text = String::new();
        for decl in dir_stems {
            text.push_str(&format!("mod {decl};\n"));
        }
        let rel = if dir.is_empty() {
            GENERATED_ROOT.to_owned()
        } else {
            format!("{dir}/{GENERATED_ROOT}")
        };
        if loaded_parents.iter().any(|(parent, _)| parent == &rel) {
            // One parent per directory: extend the loaded parent.
            for (parent, parent_text) in loaded_parents.iter_mut() {
                if parent == &rel {
                    parent_text.push_str(&text);
                }
            }
            for (source, source_text) in sources.iter_mut() {
                if source == &rel {
                    source_text.push_str(&text);
                }
            }
        } else {
            roots.insert(rel.clone());
            sources.push((rel, text));
        }
    }
    Ok(SideInputs {
        sources,
        extra,
        roots,
        test_roots,
        pass_a,
    })
}

fn side_graph(
    name: &str,
    loaded_claims: &[&str],
    files: &[FileContent],
    rev: &str,
    context: Option<&ModuleContext>,
) -> Result<ModuleGraph, p11scope_movecheck::MoveError> {
    let inputs = side_inputs(name, loaded_claims, files, rev, context)?;
    let symlinks = HashSet::new();
    let pass_b = build_graph(&GraphInput {
        sources: &inputs.sources,
        extra_paths: &inputs.extra,
        symlinks: &symlinks,
        explicit_roots: &inputs.roots,
        explicit_test_roots: &inputs.test_roots,
        rev,
    });
    // A natural refusal precedes any scaffolding artifact: pass A
    // sees only case files and claim loaders, so its error is always
    // case-visible. Pass B only adds plain stems; when pass A builds,
    // pass B's result stands (a stem conflict fails loudly, so a bad
    // stem guess surfaces as a case error, never a silent fallback).
    match (inputs.pass_a, pass_b) {
        (Err(error), _) => Err(error),
        (Ok(_), result) => result,
    }
}

/// The parent directory of a repo-relative path (`""` at the top).
fn parent_dir(rel: &str) -> &str {
    rel.rsplit_once('/').map(|(dir, _)| dir).unwrap_or("")
}

/// The R3 child directory (flat under the stem, beside a `mod.rs`),
/// with a trailing `/` unless empty. Mirrors the recipe policy for
/// the harness's plausibly-a-child guess.
fn r3_child_dir(root: &str) -> String {
    let dir = parent_dir(root);
    let is_mod = root == "mod.rs" || root.ends_with("/mod.rs");
    if is_mod {
        if dir.is_empty() {
            String::new()
        } else {
            format!("{dir}/")
        }
    } else {
        let base = root.rsplit('/').next().unwrap_or(root);
        let stem = base.strip_suffix(".rs").unwrap_or(base);
        if dir.is_empty() {
            format!("{stem}/")
        } else {
            format!("{dir}/{stem}/")
        }
    }
}

/// True for valid module identifiers (raw or plain).
fn is_module_ident(name: &str) -> bool {
    let name = name.strip_prefix("r#").unwrap_or(name);
    let mut chars = name.chars();
    match chars.next() {
        Some(first) if first.is_alphabetic() || first == '_' => {}
        _ => return false,
    }
    chars.all(|cell| cell.is_alphanumeric() || cell == '_')
        && ![
            "as", "break", "const", "continue", "crate", "else", "enum", "extern", "false", "fn",
            "for", "if", "impl", "in", "let", "loop", "match", "mod", "move", "mut", "pub", "ref",
            "return", "self", "Self", "static", "struct", "super", "trait", "true", "type",
            "unsafe", "use", "where", "while", "async", "await", "dyn", "abstract", "become",
            "box", "do", "final", "macro", "override", "priv", "typeof", "unsized", "virtual",
            "yield", "try",
        ]
        .contains(&name)
}

/// Generated-only sources for one case side (claim loaders and
/// stem parents): graph scaffolding the resolver sees.
fn generated_side_sources(case: &Case, files: &[FileContent], rev: &str) -> Vec<(String, String)> {
    let context = MODULE_CONTEXTS.iter().find(|row| row.name == case.name);
    let inputs = side_inputs(case.name, case.path_loaded, files, rev, context)
        .expect("generated sources build with the case graph");
    let present: HashSet<&str> = files.iter().map(|file| file.rel.as_str()).collect();
    inputs
        .sources
        .into_iter()
        .filter(|(rel, _)| !present.contains(rel.as_str()))
        .collect()
}

fn case_inputs(case: &Case) -> Result<(Vec<FileContent>, Vec<FileContent>, VerifyOptions), String> {
    let base: Vec<FileContent> = case
        .base
        .iter()
        .map(|(rel, text)| FileContent {
            rel: (*rel).to_owned(),
            text: (*text).to_owned(),
        })
        .collect();
    let head: Vec<FileContent> = case
        .head
        .iter()
        .map(|(rel, text)| FileContent {
            rel: (*rel).to_owned(),
            text: (*text).to_owned(),
        })
        .collect();
    let base_graph = case_graph(case, &base, "base").map_err(|error| error.to_string())?;
    let head_graph = case_graph(case, &head, "head").map_err(|error| error.to_string())?;
    // Generated scaffolding rides scope-only (never matched or
    // counted): parent-module scopes then prove over the tree rustc
    // compiles, while uncollected holders void the proof instead.
    let scope_files: Vec<FileContent> = generated_side_sources(case, &head, "head")
        .into_iter()
        .map(|(rel, text)| FileContent { rel, text })
        .collect();
    let opts = VerifyOptions {
        base_rev: "base".to_owned(),
        head_rev: "head".to_owned(),
        base_graph,
        head_graph,
        scope_files,
    };
    Ok((base, head, opts))
}

fn verify_case(case: &Case) -> Result<moves::MoveReport, String> {
    let (base, head, opts) = case_inputs(case)?;
    moves::verify_files(&base, &head, &opts).map_err(|error| error.to_string())
}

/// Multiset of debug words, sorted, for exact-kind assertions.
fn kind_words<T: std::fmt::Debug>(kinds: &[T]) -> Vec<String> {
    let mut words: Vec<String> = kinds.iter().map(|kind| format!("{kind:?}")).collect();
    words.sort();
    words
}

#[test]
fn corpus_covers_every_edit_kind() {
    // The macro keeps the enum and the list in lockstep; the length pin
    // documents the size and the per-kind loop below requires a case.
    assert_eq!(ALL_KINDS.len(), 309, "update ALL_KINDS with the enum");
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
    assert!(
        p11scope_movecheck::fmtnorm::resolve_rustfmt().is_some(),
        "fmt corpus cases need rustfmt on PATH (or $RUSTFMT)"
    );
    for case in CASES {
        match &case.expect {
            Expect::Refusal(needle) | Expect::Error(needle) => match verify_case(case) {
                Err(error) => assert!(
                    error.contains(needle),
                    "case {} ({}): error never mentions {needle:?}: {error}",
                    case.name,
                    edit_kind_name(case.kind)
                ),
                Ok(report) => panic!(
                    "case {} ({}): expected an error, got verdict: {report:?}",
                    case.name,
                    edit_kind_name(case.kind)
                ),
            },
            Expect::MoveOnly => {
                let report = verify_case(case).unwrap_or_else(|error| {
                    panic!(
                        "case {} ({}): unexpected error: {error}",
                        case.name,
                        edit_kind_name(case.kind)
                    )
                });
                assert!(
                    report.move_only,
                    "case {} ({}): expected move-only, got: {report:?}",
                    case.name,
                    edit_kind_name(case.kind)
                );
                assert!(
                    report.violations.is_empty(),
                    "case {}: move-only with violations: {report:?}",
                    case.name
                );
                assert_allowed(case, &report);
            }
            Expect::Violations(kinds) => {
                let report = verify_case(case).unwrap_or_else(|error| {
                    panic!(
                        "case {} ({}): unexpected error: {error}",
                        case.name,
                        edit_kind_name(case.kind)
                    )
                });
                assert!(
                    !report.move_only,
                    "case {} ({}): expected violations, got move-only: {report:?}",
                    case.name,
                    edit_kind_name(case.kind)
                );
                let actual: Vec<ViolationKind> =
                    report.violations.iter().map(|entry| entry.kind).collect();
                assert_eq!(
                    kind_words(&actual),
                    kind_words(kinds),
                    "case {} ({}): violation multiset differs: {report:?}",
                    case.name,
                    edit_kind_name(case.kind)
                );
                assert_allowed(case, &report);
                if let Some(needle) = case.must_mention {
                    let joined = format!("{:?}", report.violations);
                    assert!(
                        joined.contains(needle),
                        "case {}: violations never mention {needle:?}: {report:?}",
                        case.name
                    );
                }
            }
        }
    }
}

fn assert_allowed(case: &Case, report: &moves::MoveReport) {
    let actual: Vec<AllowedKind> = report.allowed.iter().map(|entry| entry.kind).collect();
    assert_eq!(
        kind_words(&actual),
        kind_words(case.allowed),
        "case {} ({}): allowed multiset differs: {report:?}",
        case.name,
        edit_kind_name(case.kind)
    );
}

fn split_fixture() -> (Vec<FileContent>, Vec<FileContent>) {
    // A plain recipe split under src/: an ordinary root keeps the
    // report/where shape minimal (tests roots would require `#[path]`
    // declarations, which validate but add loader machinery).
    let base = vec![FileContent {
        rel: "src/parent.rs".to_owned(),
        text: "// SPDX-License-Identifier: GPL-3.0-or-later\n// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\n#[test]\nfn works() {\n    assert!(true);\n}\n"
            .to_owned(),
    }];
    let head = vec![
        FileContent {
            rel: "src/parent.rs".to_owned(),
            text: "// SPDX-License-Identifier: GPL-3.0-or-later\n// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\nmod child;\n"
                .to_owned(),
        },
        FileContent {
            rel: "src/parent/child.rs".to_owned(),
            text: "// SPDX-License-Identifier: GPL-3.0-or-later\n// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\n//! split-from: src/parent.rs\n#[test]\nfn works() {\n    assert!(true);\n}\n"
                .to_owned(),
        },
    ];
    (base, head)
}

#[test]
fn renamed_tests_report_topic_moves() {
    let (base, head) = split_fixture();
    let opts = bare_opts(&base, &head);
    let report = moves::verify_files(&base, &head, &opts).unwrap();
    assert!(report.move_only, "{report:?}");
    assert_eq!(report.renamed_tests.len(), 1, "{report:?}");
    let renamed = &report.renamed_tests[0];
    assert_eq!(renamed.file, "src/parent/child.rs", "{report:?}");
    assert_eq!(renamed.added_segment, "child", "{report:?}");
    assert_eq!(renamed.name, "works", "{report:?}");
}

#[test]
fn tests_out_moves_are_not_renames() {
    let case = CASES
        .iter()
        .find(|case| case.kind == EditKind::TestsOut)
        .expect("TestsOut case");
    let report = verify_case(case).unwrap();
    assert!(report.move_only, "{report:?}");
    assert!(report.renamed_tests.is_empty(), "{report:?}");
}

/// The Q3 killing exhibit (`audit_c_chunk`'s reflow shape: split patterns
/// plus `=> *offset,` against joined patterns plus a braced arm) fails the
/// raw comparator and passes the normalised one. The raw-norm inequality
/// below is what makes the verdict load-bearing: a mutation that skips
/// stage 1b turns the `FmtReflowMatchArms` corpus verdict red.
#[test]
fn fmt_reflow_fixture_fails_the_raw_comparator() {
    let case = CASES
        .iter()
        .find(|case| case.kind == EditKind::FmtReflowMatchArms)
        .expect("FmtReflowMatchArms case");
    let base_text = case
        .base
        .iter()
        .find(|(rel, _)| *rel == "src/parent.rs")
        .expect("base root")
        .1;
    let head_text = case
        .head
        .iter()
        .find(|(rel, _)| *rel == "src/parent/tests.rs")
        .expect("head child")
        .1;
    let base_items = p11scope_movecheck::collect::collect_file("src/parent.rs", base_text)
        .expect("base parses")
        .items;
    let head_items = p11scope_movecheck::collect::collect_file("src/parent/tests.rs", head_text)
        .expect("head parses")
        .items;
    let base_fn = base_items
        .iter()
        .find(|item| item.name == "reflowed_arms")
        .expect("base fn");
    let head_fn = head_items
        .iter()
        .find(|item| item.name == "reflowed_arms")
        .expect("head fn");
    assert_ne!(
        base_fn.norm, head_fn.norm,
        "the exhibit must retokenize, or it cannot kill the raw comparator"
    );
    let report = verify_case(case).unwrap();
    assert!(report.move_only, "{report:?}");
}

#[test]
fn pub_in_paths_print_the_single_path() {
    let case = CASES
        .iter()
        .find(|case| case.kind == EditKind::VisSuperToPubIn)
        .expect("VisSuperToPubIn case");
    let report = verify_case(case).unwrap();
    assert!(report.move_only, "{report:?}");
    assert_eq!(
        report.pub_in_paths.get("src/parent.rs").map(String::as_str),
        Some("crate"),
        "{report:?}"
    );
}

#[test]
fn report_carries_its_schema() {
    let (base, head) = split_fixture();
    let opts = bare_opts(&base, &head);
    let report = moves::verify_files(&base, &head, &opts).unwrap();
    assert_eq!(report.schema, moves::SCHEMA);
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["schema"], moves::SCHEMA);
    assert_eq!(json["move_only"], true);
}

#[test]
fn verdict_ignores_file_order() {
    // The verdict and allowance multiset must not depend on which head
    // file is listed first.
    let case = CASES
        .iter()
        .find(|case| case.kind == EditKind::MoveFn)
        .expect("MoveFn case");
    for swapped in [false, true] {
        let (base, mut head, opts) = case_inputs(case).unwrap();
        if swapped {
            head.reverse();
        }
        let report = moves::verify_files(&base, &head, &opts).unwrap();
        assert!(report.move_only, "swapped={swapped}: {report:?}");
        assert_eq!(report.allowed.len(), 4, "swapped={swapped}: {report:?}");
    }
}

#[test]
fn visibility_details_name_transitions() {
    let item = CASES
        .iter()
        .find(|case| case.kind == EditKind::VisItemToSuper)
        .expect("VisItemToSuper case");
    let report = verify_case(item).unwrap();
    let entry = report
        .allowed
        .iter()
        .find(|entry| entry.kind == AllowedKind::Visibility)
        .unwrap();
    assert_eq!(entry.detail, "private -> pub(super)", "{report:?}");
    let fields = CASES
        .iter()
        .find(|case| case.kind == EditKind::MoveStructFieldVis)
        .expect("MoveStructFieldVis case");
    let report = verify_case(fields).unwrap();
    let entry = report
        .allowed
        .iter()
        .find(|entry| entry.kind == AllowedKind::Visibility)
        .unwrap();
    assert_eq!(entry.detail, "field 0: private -> pub(super)", "{report:?}");
    let widened = CASES
        .iter()
        .find(|case| case.kind == EditKind::VisToPub)
        .expect("VisToPub case");
    let report = verify_case(widened).unwrap();
    assert_eq!(report.violations.len(), 1, "{report:?}");
    assert_eq!(report.violations[0].detail, "private -> pub", "{report:?}");
}

#[test]
fn abridge_truncates_long_comments() {
    let long = format!("// {}", "x".repeat(117));
    assert_eq!(long.len(), 120);
    let longer = format!("{long}x");
    assert_eq!(longer.len(), 121);
    // A two-byte character straddling position 120: bytes 119-120.
    let wide = format!("// {}éy", "x".repeat(116));
    assert_eq!(wide.len(), 122);
    let base = vec![FileContent {
        rel: "src/parent.rs".to_owned(),
        text: "pub fn f() -> u32 {\n    1\n}\n".to_owned(),
    }];
    let wide_expected = format!("gained `// {}…`", "x".repeat(116));
    for (name, comment, expected) in [
        ("exact", long.clone(), format!("gained `{long}`")),
        (
            "over",
            longer.clone(),
            format!("gained `{}…`", &longer[..120]),
        ),
        ("wide", wide, wide_expected),
    ] {
        let head = vec![FileContent {
            rel: "src/parent.rs".to_owned(),
            text: format!("{comment}\npub fn f() -> u32 {{\n    1\n}}\n"),
        }];
        let opts = bare_opts(&base, &head);
        let report = moves::verify_files(&base, &head, &opts).unwrap();
        assert_eq!(report.violations.len(), 1, "{name}: {report:?}");
        assert_eq!(
            &report.violations[0].detail, &expected,
            "{name}: {report:?}"
        );
    }
}

#[test]
fn moved_lists_cross_file_pairs() {
    let moved = CASES
        .iter()
        .find(|case| case.kind == EditKind::MoveFn)
        .expect("MoveFn case");
    let report = verify_case(moved).unwrap();
    assert!(report.move_only, "{report:?}");
    assert_eq!(report.moved.len(), 1, "{report:?}");
    let entry = &report.moved[0];
    assert_eq!(entry.kind, "fn");
    assert_eq!(entry.name, "helper");
    assert_eq!(entry.from, "src/parent.rs");
    assert_eq!(entry.to, "src/parent/child.rs");
}

#[test]
fn report_counts_items_per_side() {
    let moved = CASES
        .iter()
        .find(|case| case.kind == EditKind::MoveFn)
        .expect("MoveFn case");
    let report = verify_case(moved).unwrap();
    assert_eq!(report.items_base, 2, "{report:?}");
    assert_eq!(report.items_head, 5, "{report:?}");
    let out = CASES
        .iter()
        .find(|case| case.kind == EditKind::TestsOut)
        .expect("TestsOut case");
    let report = verify_case(out).unwrap();
    assert_eq!(report.items_base, 5, "{report:?}");
    assert_eq!(report.items_head, 5, "{report:?}");
    // An orphan child contributes a consumed header but no declaration:
    // only the header is dropped from the head count.
    let orphan = CASES
        .iter()
        .find(|case| case.kind == EditKind::OrphanChild)
        .expect("OrphanChild case");
    let report = verify_case(orphan).unwrap();
    assert_eq!(report.items_base, 2, "{report:?}");
    assert_eq!(report.items_head, 2, "{report:?}");
}

#[test]
fn where_moved_maps_base_items_to_head_files() {
    let (base, head) = split_fixture();
    let opts = bare_opts(&base, &head);
    let rows = moves::where_moved("src/parent.rs", &base, &head, &opts).unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].kind, "fn");
    assert_eq!(rows[0].name, "works");
    assert_eq!(rows[0].head.as_deref(), Some("src/parent/child.rs"));
    assert_eq!(rows[0].head_line, Some(4));
}

#[test]
fn items_inventory_lists_spans_cfgs_and_vis() {
    use std::fmt::Write as _;
    let mut path = std::env::temp_dir();
    path.push(format!("movecheck-items-{}.rs", std::process::id()));
    let text = "pub struct Widget {\n    pub hits: u64,\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn counts() {\n        assert!(true);\n    }\n}\n";
    std::fs::write(&path, text).unwrap();
    let rows = p11scope_movecheck::items::inventory(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    let mut summary = String::new();
    for row in &rows {
        let _ = writeln!(
            summary,
            "{} {} {}-{} cfg=[{}] vis=[{}] {}",
            row.kind, row.name, row.start, row.end, row.cfg, row.vis, row.envelope
        );
    }
    assert!(summary.contains("struct Widget 1-3"), "{summary}");
    assert!(summary.contains("vis=[pub]"), "{summary}");
    assert!(summary.contains("mod tests 5-11"), "{summary}");
    assert!(summary.contains("fn counts 7-10"), "{summary}");
    assert!(summary.contains("cfg=[# [cfg (test)]]"), "{summary}");
    assert!(!summary.contains("impl"), "{summary}");
    let counts = rows.iter().find(|row| row.name == "counts").unwrap();
    assert_eq!(counts.lines, 4);
    assert_eq!(counts.envelope, "mod tests");
}

/// Resolve the oracle rustc: `$RUSTC`, else `rustc` on `PATH`.
fn resolve_oracle_rustc() -> Option<PathBuf> {
    if let Some(var) = std::env::var_os("RUSTC") {
        let path = PathBuf::from(&var);
        if path.is_file() {
            return Some(path);
        }
        // A bare command name (or a missing override): fall through to
        // the `PATH` search unless it names a path at all.
        if var
            .to_string_lossy()
            .chars()
            .any(|cell| cell == '/' || cell == '\\')
        {
            return None;
        }
    }
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join("rustc");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Scratch directory for one oracle side (case files plus generated
/// context, compiled as real crates). Unique per process so parallel
/// lanes never share it.
fn oracle_scratch(case: &str, side: &str) -> PathBuf {
    let mut safe: String = case
        .chars()
        .map(|cell| {
            if cell.is_ascii_alphanumeric() || cell == '-' || cell == '_' {
                cell
            } else {
                '_'
            }
        })
        .collect();
    safe.truncate(64);
    std::env::temp_dir().join(format!(
        "movecheck-oracle-{}-{safe}-{side}",
        std::process::id()
    ))
}

/// Write one oracle side's pass-B inputs: compared sources plus
/// generated parents verbatim, occupants as empty files (existence
/// is all directory traversal needs; rustc never reads them).
fn materialize_side(dir: &Path, inputs: &SideInputs) {
    if dir.exists() {
        std::fs::remove_dir_all(dir).unwrap();
    }
    for (rel, text) in &inputs.sources {
        let path = dir.join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&path, text).unwrap();
    }
    for rel in &inputs.extra {
        let path = dir.join(rel);
        if path.exists() {
            continue;
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&path, "").unwrap();
    }
    std::fs::create_dir_all(dir.join("out")).unwrap();
}

/// True when a rustc failure happened after module expansion
/// completed (name resolution, visibility, privacy, missing extern
/// crates): every module was already loaded, so the dep-info file set
/// is complete and comparable (probed: E0432/E0463 still list every
/// module). Expansion failures (missing or ambiguous modules,
/// unreadable files, cycles, malformed or absolute `#[path]`) leave
/// partial dep-info and are skipped. Unknown diagnostics fail closed
/// to skipping.
fn dep_info_complete_after(stderr_headline: &str) -> bool {
    const POST_EXPANSION: &[&str] = &[
        "error[E0432]", // unresolved import
        "error[E0433]", // failed to resolve
        "error[E0425]", // cannot find in scope
        "error[E0405]", // cannot find trait
        "error[E0603]", // private or unresolved
        "error[E0449]", // visibility qualifier
        "error[E0259]", // duplicate item
        "error[E0428]", // defined multiple times
                        // (E0463 deliberately absent: rustc 1.99 emits no
                        // dep-info for it (1.88 did), so there is nothing
                        // complete to compare.)
    ];
    POST_EXPANSION
        .iter()
        .any(|needle| stderr_headline.starts_with(needle))
        || stderr_headline.contains("cannot find macro")
        || stderr_headline.contains("cannot find attribute")
}

/// A rustc dep-info path back to a resolver rel: dep-info spells
/// paths as opened (rustc never normalizes `..`, probe P15), so the
/// oracle lexically cleans them (`.` dropped, `..` popping) before
/// comparing against the resolver's normalized targets.
fn normalize_dep_path(path: &str) -> String {
    let mut stack: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." && stack.last().is_some_and(|top| *top != "..") {
            stack.pop();
            continue;
        }
        stack.push(segment);
    }
    stack.join("/")
}

/// The oracle: every corpus side the resolver builds, rustc compiles
/// (each root as its own crate, `--emit=dep-info`), and the
/// resolver's reached file set must match rustc's dep-info file set
/// exactly — any difference is RED. `--emit=dep-info` parses and
/// expands without typechecking, so ill-typed fragments still compare
/// and only module shapes gate success. Sides where the resolver
/// refuses (pinned refusal needles, not file sets) or rustc fails
/// (broken module shapes) carry no comparable pair and are counted,
/// never silently dropped: the summary names every skip.
#[test]
fn oracle_agrees_with_rustc_dep_info() {
    let rustc = resolve_oracle_rustc();
    assert!(rustc.is_some(), "oracle needs rustc on PATH (or $RUSTC)");
    let rustc = rustc.unwrap();
    let version = std::process::Command::new(&rustc)
        .arg("--version")
        .output()
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_owned())
        .unwrap_or_else(|_| "<version query failed>".to_owned());
    let mut compared: Vec<(String, String)> = Vec::new();
    let mut skipped_resolver: Vec<(String, String, String)> = Vec::new();
    let mut skipped_rustc: Vec<(String, String, String)> = Vec::new();
    let mut failures: Vec<String> = Vec::new();
    for case in CASES {
        let context = MODULE_CONTEXTS.iter().find(|row| row.name == case.name);
        for (side, texts) in [("base", &case.base), ("head", &case.head)] {
            let files: Vec<FileContent> = texts
                .iter()
                .map(|(rel, text)| FileContent {
                    rel: (*rel).to_owned(),
                    text: (*text).to_owned(),
                })
                .collect();
            let inputs = side_inputs(case.name, case.path_loaded, &files, side, context)
                .expect("oracle inputs build like the verdict inputs");
            let graph = match side_graph(case.name, case.path_loaded, &files, side, context) {
                Ok(graph) => graph,
                Err(error) => {
                    skipped_resolver.push((
                        case.name.to_owned(),
                        side.to_owned(),
                        error.to_string().chars().take(120).collect(),
                    ));
                    continue;
                }
            };
            let dir = oracle_scratch(case.name, side);
            materialize_side(&dir, &inputs);
            let mut roots: Vec<&String> = graph.roots.iter().collect();
            roots.sort();
            let mut dep_union: HashSet<String> = HashSet::new();
            let mut rustc_error: Option<String> = None;
            for (index, root) in roots.iter().enumerate() {
                let dep = dir.join("out").join(format!("root{index}.d"));
                let output = std::process::Command::new(&rustc)
                    .args([
                        "--edition",
                        "2021",
                        "--crate-type",
                        "lib",
                        "--emit=dep-info",
                        root,
                        "-o",
                    ])
                    .arg(&dep)
                    .current_dir(&dir)
                    .output()
                    .unwrap_or_else(|error| panic!("cannot run oracle rustc: {error}"));
                if !output.status.success() {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    let headline: String = stderr
                        .lines()
                        .next()
                        .unwrap_or("<empty stderr>")
                        .chars()
                        .take(120)
                        .collect();
                    // Post-expansion failures still compared: the
                    // module set is complete, only names failed.
                    if dep_info_complete_after(&headline) {
                        match std::fs::read_to_string(&dep) {
                            Ok(text) => {
                                dep_union.extend(
                                    parse_dep_info(&text)
                                        .into_iter()
                                        .map(|path| normalize_dep_path(path.as_str())),
                                );
                                continue;
                            }
                            Err(_) => {
                                let out_dir = dir.join("out");
                                let listing = std::fs::read_dir(&out_dir)
                                    .map(|entries| {
                                        entries
                                            .filter_map(|entry| {
                                                entry.ok().map(|entry| {
                                                    entry.file_name().to_string_lossy().into_owned()
                                                })
                                            })
                                            .collect::<Vec<_>>()
                                            .join(",")
                                    })
                                    .unwrap_or_else(|_| "<unlistable>".to_owned());
                                let stderr_tail: String = stderr
                                    .lines()
                                    .skip(1)
                                    .take(3)
                                    .collect::<Vec<_>>()
                                    .join(" | ")
                                    .chars()
                                    .take(200)
                                    .collect();
                                rustc_error = Some(format!(
                                    "{headline} (no dep-info at {}; out=[{listing}]; more=[{stderr_tail}])",
                                    dep.display()
                                ));
                                break;
                            }
                        }
                    }
                    rustc_error = Some(headline);
                    break;
                }
                let text = std::fs::read_to_string(&dep).unwrap_or_else(|_| {
                    panic!(
                        "rustc succeeded without dep-info for {}:{side} root {root} (dir kept at {})",
                        case.name,
                        dir.display()
                    )
                });
                dep_union.extend(
                    parse_dep_info(&text)
                        .into_iter()
                        .map(|path| normalize_dep_path(path.as_str())),
                );
            }
            if let Some(reason) = rustc_error {
                skipped_rustc.push((case.name.to_owned(), side.to_owned(), reason));
                std::fs::remove_dir_all(&dir).ok();
                continue;
            }
            let (unconditional, conditional) = graph.reached_loads();
            match compare_module_loads(&unconditional, &conditional, &dep_union) {
                Ok(()) => {
                    compared.push((case.name.to_owned(), side.to_owned()));
                    std::fs::remove_dir_all(&dir).ok();
                }
                Err(diff) => {
                    failures.push(format!(
                        "{}:{side}: missing_from_dep_info={:?} unexplained={:?} (dir kept at {})",
                        case.name,
                        diff.missing_from_dep_info,
                        diff.unexplained,
                        dir.display()
                    ));
                }
            }
        }
    }
    println!(
        "oracle ({version}): compared={} resolver-skipped={} rustc-skipped={}",
        compared.len(),
        skipped_resolver.len(),
        skipped_rustc.len()
    );
    for (case, side, reason) in skipped_resolver.iter() {
        println!("oracle skip (resolver refused): {case}:{side}: {reason}");
    }
    for (case, side, reason) in skipped_rustc.iter() {
        println!("oracle skip (rustc failed): {case}:{side}: {reason}");
    }
    // Coverage: every move-only side compares, except the exempt
    // fragments below, which reference files or crates outside the
    // materialized tree (rustc emits no dep-info for them on the
    // project toolchain, so no pair exists). movecheck still proves
    // these moves relatively (both sides share the gap); the oracle
    // cannot corroborate them. The exemption is a closed pair set:
    // any new gap fails, and stale exemptions print (toolchain drift
    // may compare more, never less).
    const EXEMPT: &[(&str, &str)] = &[
        (
            "root-relative-include-moves",
            "include! of an absolute path rustc cannot read",
        ),
        (
            "extern-crate-and-trait-alias-move",
            "extern crate has no dep-info on rustc 1.99 (E0463)",
        ),
        (
            "nested-decl-unchanged",
            "unchanged dangling nested decl (E0583); compared, not compiled",
        ),
        (
            "r16-include-with-unrelated-manifest",
            "include! of an absolute path rustc cannot read",
        ),
        (
            "absolute-include-moves",
            "include! of an absolute path rustc cannot read",
        ),
        (
            "unchanged-path-loader-tolerated",
            "unchanged dangling #[path] loader, tolerated by design",
        ),
    ];
    let compared_set: HashSet<(String, String)> = compared.into_iter().collect();
    let exempt_set: HashSet<(String, String)> = EXEMPT
        .iter()
        .flat_map(|(case, _)| ["base", "head"].map(|side| ((*case).to_owned(), side.to_owned())))
        .collect();
    let mut uncovered: Vec<String> = Vec::new();
    for case in CASES {
        if !matches!(case.expect, Expect::MoveOnly) {
            continue;
        }
        for side in ["base", "head"] {
            let pair = (case.name.to_owned(), side.to_owned());
            if !compared_set.contains(&pair) && !exempt_set.contains(&pair) {
                uncovered.push(format!("{}:{side}", case.name));
            }
        }
    }
    for (case, side) in &compared_set {
        if exempt_set.contains(&(case.clone(), side.clone())) {
            println!("oracle note: exempt side now compares: {case}:{side}");
        }
    }
    assert!(
        uncovered.is_empty(),
        "oracle never compared move-only sides: {uncovered:?}"
    );
    assert!(
        failures.is_empty(),
        "oracle RED ({} compared):\n{}",
        compared_set.len(),
        failures.join("\n")
    );
}

/// Scratch directory for one grant-oracle side. A distinct prefix
/// from the dep-info oracle: both tests run in one process and must
/// never share a materialized tree.
fn grant_scratch(case: &str, side: &str) -> PathBuf {
    let mut safe: String = case
        .chars()
        .map(|cell| {
            if cell.is_ascii_alphanumeric() || cell == '-' || cell == '_' {
                cell
            } else {
                '_'
            }
        })
        .collect();
    safe.truncate(64);
    std::env::temp_dir().join(format!(
        "movecheck-grant-{}-{safe}-{side}",
        std::process::id()
    ))
}

/// The grant oracle: every case the proof grants (move-only, or a
/// `TestsOut` allow on a violation verdict) must compile under rustc
/// 1.99.1 (`--edition 2024 --crate-type lib`, each root its own
/// crate, both sides). A grant on a tree rustc rejects is a false
/// proof and fails the suite. Exemptions hold only pairs rustc
/// cannot judge: fragments reaching outside the materialized tree
/// (absolute includes, extern crates, external macros, external
/// self types), plus tolerance pins whose identical both-sides
/// break predates the move, so no compiling tree exists by design.
/// Every entry is consumed on both sides; a head-only gap cannot
/// hide here.
#[test]
fn oracle_grants_compile_with_rustc() {
    let rustc = resolve_oracle_rustc();
    assert!(
        rustc.is_some(),
        "grant oracle needs rustc on PATH (or $RUSTC)"
    );
    let rustc = rustc.unwrap();
    let version = std::process::Command::new(&rustc)
        .arg("--version")
        .output()
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_owned())
        .unwrap_or_else(|_| "<version query failed>".to_owned());
    assert!(
        version.starts_with("rustc 1.99.1"),
        "grant oracle pins rustc 1.99.1, found {version}"
    );
    // Exemptions: fragment-external gaps rustc cannot judge
    // (absolute includes, extern crates, external macros and self
    // types), plus tolerance pins whose identical both-sides break
    // predates the move. Every entry below is consumed on both
    // sides; nothing here excuses a broken granted head.
    const EXEMPT: &[(&str, &str)] = &[
        (
            "root-relative-include-moves",
            "include! of an absolute path rustc cannot read",
        ),
        (
            "extern-crate-and-trait-alias-move",
            "extern crate has no provider on rustc 1.99 (E0463)",
        ),
        (
            "nested-decl-unchanged",
            "unchanged dangling nested decl (E0583); tolerance pin",
        ),
        (
            "r16-include-with-unrelated-manifest",
            "include! of an absolute path rustc cannot read",
        ),
        (
            "absolute-include-moves",
            "include! of an absolute path rustc cannot read",
        ),
        (
            "unchanged-path-loader-tolerated",
            "unchanged dangling #[path] loader; tolerance pin",
        ),
        (
            "macro-call-moves",
            "macro definition external to the fragment",
        ),
        (
            "trait-macro-moves",
            "macro definition external to the fragment",
        ),
        (
            "extern-statics-move",
            "macro definition external to the fragment",
        ),
        (
            "macro-order-different-names",
            "macro definitions external to the fragment (order pin)",
        ),
        (
            "impl-plain-moves",
            "impl self type external to the fragment",
        ),
        (
            "impl-doctest-stays",
            "impl self type external to the fragment",
        ),
    ];
    let mut compiled: usize = 0;
    let mut exempted: Vec<(&str, &str, &str)> = Vec::new();
    let mut consumed: HashSet<(String, String)> = HashSet::new();
    let mut failures: Vec<String> = Vec::new();
    for case in CASES {
        let granted = matches!(case.expect, Expect::MoveOnly)
            || case
                .allowed
                .iter()
                .any(|kind| matches!(kind, AllowedKind::TestsOut));
        if !granted {
            continue;
        }
        // Exemptions apply per side: a head-only exemption would hide
        // a broken granted head, so consumption is tracked per side
        // and every entry must be consumed on both sides below.
        let reason = EXEMPT
            .iter()
            .find(|(name, _)| *name == case.name)
            .map(|(_, reason)| *reason);
        let context = MODULE_CONTEXTS.iter().find(|row| row.name == case.name);
        for (side, texts) in [("base", &case.base), ("head", &case.head)] {
            if let Some(reason) = reason {
                exempted.push((case.name, side, reason));
                consumed.insert((case.name.to_owned(), side.to_owned()));
                continue;
            }
            let files: Vec<FileContent> = texts
                .iter()
                .map(|(rel, text)| FileContent {
                    rel: (*rel).to_owned(),
                    text: (*text).to_owned(),
                })
                .collect();
            let inputs = side_inputs(case.name, case.path_loaded, &files, side, context)
                .expect("grant oracle inputs build like the verdict inputs");
            let graph = match side_graph(case.name, case.path_loaded, &files, side, context) {
                Ok(graph) => graph,
                Err(error) => {
                    failures.push(format!(
                        "{}:{side}: resolver refused a granted side: {error}",
                        case.name
                    ));
                    continue;
                }
            };
            let dir = grant_scratch(case.name, side);
            materialize_side(&dir, &inputs);
            let mut roots: Vec<&String> = graph.roots.iter().collect();
            roots.sort();
            for (index, root) in roots.iter().enumerate() {
                let rlib = dir.join("out").join(format!("grant{index}.rlib"));
                let output = std::process::Command::new(&rustc)
                    .args(["--edition", "2024", "--crate-type", "lib", root, "-o"])
                    .arg(&rlib)
                    .current_dir(&dir)
                    .output()
                    .unwrap_or_else(|error| panic!("cannot run grant rustc: {error}"));
                if !output.status.success() {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    let headline: String = stderr
                        .lines()
                        .next()
                        .unwrap_or("<empty stderr>")
                        .chars()
                        .take(160)
                        .collect();
                    failures.push(format!("{}:{side} root {root}: {headline}", case.name));
                } else {
                    compiled += 1;
                }
            }
        }
    }
    let mut stale: Vec<String> = Vec::new();
    for (name, _) in EXEMPT {
        for side in ["base", "head"] {
            if !consumed.contains(&((*name).to_owned(), side.to_owned())) {
                stale.push(format!("{name}:{side}"));
            }
        }
    }
    println!(
        "grant oracle ({version}): compiled={compiled} exempt_cases={} exempt_sides={}",
        EXEMPT.len(),
        exempted.len()
    );
    for (name, side, reason) in &exempted {
        println!("grant oracle exempt: {name}:{side} ({reason})");
    }
    assert!(
        stale.is_empty(),
        "grant oracle: {} unconsumed exemption sides: {}",
        stale.len(),
        stale.join(", ")
    );
    assert_eq!(
        compiled, 184,
        "grant oracle: compiled count moved (grants added or lost?)"
    );
    assert!(
        failures.is_empty(),
        "grant oracle RED ({} compiled):\n{}",
        compiled,
        failures.join("\n")
    );
}

/// The worktree top (the test runs anywhere under it).
fn oracle_worktree_top() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let output = std::process::Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .current_dir(&manifest_dir)
        .output()
        .expect("oracle needs git for the worktree top");
    assert!(
        output.status.success(),
        "git rev-parse failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    PathBuf::from(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

/// All `.rs` files under a directory, as top-relative rels.
fn oracle_rs_files(top: &Path, dir: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![top.join(dir)];
    while let Some(path) = stack.pop() {
        let entries = std::fs::read_dir(&path)
            .unwrap_or_else(|_| panic!("oracle cannot list {}", path.display()));
        for entry in entries {
            let entry = entry.unwrap();
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                out.push(
                    path.strip_prefix(top)
                        .unwrap()
                        .to_string_lossy()
                        .replace('\\', "/"),
                );
            }
        }
    }
    out.sort();
    out
}

/// Own-tree oracle (heavy): the resolver over the worktree's `src/`
/// tree must agree with cargo dep-info for the p11scope lib+bin
/// units. Ignored by default (it runs a full cargo build); run it
/// explicitly and quote the result:
///
/// ```sh
/// cargo test --manifest-path crates/devtools/movecheck/Cargo.toml \
///   --test corpus oracle_own_tree -- --ignored --nocapture
/// ```
///
/// Only the module universe compares (`src/**/*.rs`): build-script
/// `rerun-if-changed` entries are fingerprints, not module loads, and
/// cargo merges them into the same `.d` files.
#[test]
#[ignore]
fn oracle_own_tree_matches_cargo_dep_info() {
    let top = oracle_worktree_top();
    let manifest = std::fs::read_to_string(top.join("Cargo.toml")).unwrap();
    assert!(
        manifest.contains("name = \"p11scope\""),
        "oracle expects the p11scope root manifest"
    );
    let rels = oracle_rs_files(&top, "src");
    assert!(
        rels.contains(&"src/lib.rs".to_owned()),
        "oracle expects src/lib.rs"
    );
    // Manifests ride in sources (the graph splits them out).
    let mut sources: Vec<(String, String)> = rels
        .iter()
        .map(|rel| (rel.clone(), std::fs::read_to_string(top.join(rel)).unwrap()))
        .collect();
    sources.push(("Cargo.toml".to_owned(), manifest));
    let extra: Vec<String> = Vec::new();
    let symlinks = HashSet::new();
    let roots = HashSet::new();
    let test_roots = HashSet::new();
    // The real tree compiles, so the graph must build: any refusal
    // here is oracle RED, never a skip.
    let graph = build_graph(&GraphInput {
        sources: &sources,
        extra_paths: &extra,
        symlinks: &symlinks,
        explicit_roots: &roots,
        explicit_test_roots: &test_roots,
        rev: "worktree",
    })
    .expect("oracle: resolver must build over the compiling tree");
    // The same cargo that runs the tests builds the tree (offline,
    // locked, lane job bound) into a private target dir, so the
    // harvested `.d` files can only be this build's units (a shared
    // target dir would mix in stale hashes): no toolchain guessing,
    // no staleness.
    let target_dir =
        std::env::temp_dir().join(format!("movecheck-oracle-target-{}", std::process::id()));
    if target_dir.exists() {
        std::fs::remove_dir_all(&target_dir).unwrap();
    }
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let output = std::process::Command::new(&cargo)
        .args([
            "build",
            "--locked",
            "--offline",
            "-p",
            "p11scope",
            "--lib",
            "--bins",
        ])
        .env("CARGO_BUILD_JOBS", "2")
        .env("CARGO_TARGET_DIR", &target_dir)
        .current_dir(&top)
        .output()
        .expect("oracle cannot run cargo build");
    assert!(
        output.status.success(),
        "oracle cargo build failed: {}",
        String::from_utf8_lossy(&output.stderr)
            .chars()
            .take(2000)
            .collect::<String>()
    );
    // Every `p11scope-<hash>.d` in the private `deps/` is one current
    // lib/bin unit (sibling crates carry longer prefixes).
    let deps = target_dir.join("debug").join("deps");
    let mut dep_files: Vec<PathBuf> = Vec::new();
    for entry in
        std::fs::read_dir(&deps).unwrap_or_else(|_| panic!("oracle missing {}", deps.display()))
    {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if !name.starts_with("p11scope-") || !name.ends_with(".d") {
            continue;
        }
        let hash = name["p11scope-".len()..name.len() - ".d".len()].to_owned();
        if hash.len() != 16 || !hash.chars().all(|cell| cell.is_ascii_hexdigit()) {
            continue;
        }
        dep_files.push(path);
    }
    dep_files.sort();
    assert!(
        dep_files.len() >= 2,
        "oracle expected lib+bin dep-info, found {dep_files:?}"
    );
    let mut dep_union: HashSet<String> = HashSet::new();
    for dep in &dep_files {
        let text = std::fs::read_to_string(dep).unwrap();
        for path in parse_dep_info(&text) {
            // Cargo spells crate files top-relative already; anything
            // absolute relativizes, anything else falls outside.
            let rel = if Path::new(&path).is_absolute() {
                let Ok(rel) = PathBuf::from(&path)
                    .strip_prefix(&top)
                    .map(|rel| rel.to_path_buf())
                else {
                    continue;
                };
                rel.to_string_lossy().replace('\\', "/")
            } else {
                path.clone()
            };
            if rel.starts_with("src/") && rel.ends_with(".rs") {
                dep_union.insert(normalize_dep_path(&rel));
            }
        }
    }
    let units = dep_files.len();
    let (unconditional, conditional) = graph.reached_loads();
    println!(
        "own-tree oracle: units={units} dep_files={} resolver_unconditional={} resolver_conditional={}",
        dep_union.len(),
        unconditional.len(),
        conditional.len()
    );
    match compare_module_loads(&unconditional, &conditional, &dep_union) {
        Ok(()) => {
            std::fs::remove_dir_all(&target_dir).ok();
        }
        Err(diff) => panic!(
            "own-tree oracle RED (target kept at {}): missing_from_dep_info={:?} unexplained={:?}",
            target_dir.display(),
            diff.missing_from_dep_info,
            diff.unexplained
        ),
    }
}
