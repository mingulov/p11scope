//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! JSON document model. Field shapes mirror `p11scope-mirror-extract`
//! where they overlap (spans, item paths); call facts are new here.

use serde::Serialize;

/// 1-based line span.
#[derive(Debug, Clone, Serialize)]
pub struct SpanDoc {
    pub start_line: usize,
    pub end_line: usize,
}

/// One function definition (free function or method).
/// `has_body` is false for bodyless trait declarations (never
/// flaggable, never a call target: calls bind implementations).
/// `arity` counts signature inputs (destructured patterns bind
/// several `params` names to one input; `param_inputs` maps each
/// name to its input index). `param_types` carries one raw type
/// per input (`"self"` for the receiver). `impl_self` is the
/// enclosing `impl` self-type name, if directly inside one
/// (never a trait name: trait defaults resolve to implementors).
/// `test_context` is true when any ancestor item/module/impl/fn
/// is test-gated (`cfg(test)`-only, `#[test]` on fns).
#[derive(Debug, Clone, Serialize)]
pub struct DefDoc {
    pub name: String,
    pub kind: String,
    pub path: Vec<String>,
    pub span: SpanDoc,
    pub keyword_line: usize,
    pub params: Vec<String>,
    pub has_body: bool,
    pub arity: usize,
    pub param_types: Vec<String>,
    pub param_inputs: Vec<usize>,
    pub impl_self: Option<String>,
    pub test_context: bool,
}

/// One call argument: exact source text, referenced variable idents
/// (member slots excluded), and whether it is a bare string literal.
#[derive(Debug, Clone, Serialize)]
pub struct ArgDoc {
    pub text: String,
    pub idents: Vec<String>,
    pub is_bare_str: bool,
}

/// One reported call. `segments` is the callee as written; `resolved`
/// is the canonical path after alias expansion (None unless
/// `resolution` is `resolved`). `receiver_text`/`receiver_idents` are
/// set for method calls (the target-selecting operand of
/// `Path::canonicalize`-shaped calls). `receiver_simple` is the bare
/// receiver ident when the receiver is a single-segment path
/// (including `self`); anything else (calls, field chains, index)
/// leaves it None, since only bare idents carry a known type.
/// Resolution `shadowed`/`ambiguous`/`unresolved` never resolve.
/// `test_context` is true when any ancestor item/module/impl/fn/
/// statement/match-arm/field/element/argument is test-gated
/// (`cfg(test)`-only, `#[test]` on fns); macro-invocation items
/// reset the context to the invocation's own gating.
#[derive(Debug, Clone, Serialize)]
pub struct CallDoc {
    pub line: usize,
    pub col: usize,
    pub enclosing: Option<String>,
    pub form: String,
    pub segments: Vec<String>,
    pub resolved: Option<Vec<String>>,
    pub resolution: String,
    pub receiver_text: Option<String>,
    pub receiver_idents: Vec<String>,
    pub receiver_simple: Option<String>,
    pub args: Vec<ArgDoc>,
    pub test_context: bool,
}

/// One `let`/`for`/assignment binding with its right-hand side.
#[derive(Debug, Clone, Serialize)]
pub struct LetDoc {
    pub name: String,
    pub rhs_text: String,
    pub rhs_idents: Vec<String>,
}

/// Binding facts for one function that contains reported calls.
#[derive(Debug, Clone, Serialize)]
pub struct FnDoc {
    pub name: String,
    pub span: SpanDoc,
    pub params: Vec<String>,
    pub lets: Vec<LetDoc>,
}

/// A macro invocation whose tokens did not re-parse, carrying idents
/// of interest. The checker judges these by hand (fail-closed).
/// `test_context` follows the same ancestor rule as calls.
#[derive(Debug, Clone, Serialize)]
pub struct MacroDoc {
    pub line: usize,
    pub enclosing: Option<String>,
    pub path: String,
    pub idents: Vec<String>,
    pub test_context: bool,
}

/// Typed per-file failure. Callers must fail loudly, never skip.
#[derive(Debug, Clone, Serialize)]
pub struct ErrorDoc {
    pub code: String,
    pub detail: String,
}

/// One extracted file. `test_spans` lists the line spans of
/// test-gated constructs (the exact layer's test lookup; call
/// records carry their own `test_context`).
#[derive(Debug, Clone, Serialize)]
pub struct FileDoc {
    pub path: String,
    pub defs: Vec<DefDoc>,
    pub fns: Vec<FnDoc>,
    pub calls: Vec<CallDoc>,
    pub macros: Vec<MacroDoc>,
    pub test_spans: Vec<SpanDoc>,
    pub error: Option<ErrorDoc>,
}
