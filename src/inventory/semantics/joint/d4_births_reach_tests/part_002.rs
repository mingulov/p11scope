
/// Zero-argument methods a receiver is seen through: they hand
/// back the same collection (or a copy of it), so a walk on their
/// result walks the collection.
const ADAPTERS: &[&str] = &[
    "as_ref",
    "as_mut",
    "as_deref",
    "as_deref_mut",
    "as_slice",
    "as_mut_slice",
    "borrow",
    "borrow_mut",
    "clone",
    "to_vec",
    "to_owned",
    "unwrap",
];

/// Point lookups: one element of a watched collection by key or
/// index. The element is itself walked only after an unwrap
/// ([`UNWRAPS`]) or inside a projecting closure ([`PROJECTORS`]);
/// the bare `Option` they return iterates at most once, so
/// `get(k).iter()` is no walk.
const POINT_LOOKUPS: &[&str] = &["get", "get_mut"];

/// Unwraps that hand back a point lookup's element (the nested
/// collection itself).
const UNWRAPS: &[&str] = &["unwrap", "expect", "unwrap_or_default"];

/// `Option` combinators whose closure receives a point lookup's
/// element: their closure parameters alias the nested collection.
const PROJECTORS: &[&str] = &[
    "map",
    "and_then",
    "map_or",
    "map_or_else",
    "is_some_and",
    "is_none_or",
    "filter",
    "inspect",
];

/// The collection a point lookup reads (`watched.get(k)`, seen
/// through `&`, parentheses and the zero-argument [`ADAPTERS`] other
/// than an unwrap), or `None` when the expression is no point
/// lookup on a watched receiver.
fn point_lookup_root(expr: &syn::Expr, locals: &BTreeSet<String>) -> Option<String> {
    match expr {
        syn::Expr::MethodCall(call) => {
            let method = call.method.to_string();
            if POINT_LOOKUPS.contains(&method.as_str()) && call.args.len() == 1 {
                receiver_name(&call.receiver, locals)
            } else if call.args.is_empty()
                && ADAPTERS.contains(&method.as_str())
                && !UNWRAPS.contains(&method.as_str())
            {
                point_lookup_root(&call.receiver, locals)
            } else {
                None
            }
        }
        syn::Expr::Reference(reference) => point_lookup_root(&reference.expr, locals),
        syn::Expr::Paren(paren) => point_lookup_root(&paren.expr, locals),
        syn::Expr::Group(group) => point_lookup_root(&group.expr, locals),
        _ => None,
    }
}

/// Methods that answer a scalar about a collection: a local bound
/// from one is a number or a flag, never an alias.
const SCALARS: &[&str] = &[
    "len",
    "is_empty",
    "contains",
    "contains_key",
    "is_some",
    "is_none",
    "is_some_and",
    "is_none_or",
    "is_ok",
    "is_err",
    "hasher",
];

/// The names a pattern binds.
fn pat_bindings(pat: &syn::Pat) -> BTreeSet<String> {
    struct Bindings(BTreeSet<String>);
    impl<'ast> syn::visit::Visit<'ast> for Bindings {
        fn visit_pat_ident(&mut self, pat: &'ast syn::PatIdent) {
            self.0.insert(pat.ident.to_string());
            syn::visit::visit_pat_ident(self, pat);
        }
    }
    let mut bindings = Bindings(BTreeSet::new());
    syn::visit::Visit::visit_pat(&mut bindings, pat);
    bindings.0
}

/// Whether an expression reads a watched collection (or part of
/// one) at its root: a [`FIELDS`] member, its zero-argument accessor
/// or a watched local, seen through method chains (any arguments), indexing, `&`, `*`,
/// parentheses and `?`. A scalar answer ([`SCALARS`]) ends it.
fn reads_watched(expr: &syn::Expr, locals: &BTreeSet<String>) -> bool {
    match expr {
        syn::Expr::Field(field) => match &field.member {
            syn::Member::Named(ident) if FIELDS.contains(&ident.to_string().as_str()) => true,
            _ => reads_watched(&field.base, locals),
        },
        syn::Expr::Path(path) => {
            path.qself.is_none()
                && path.path.segments.len() == 1
                && locals.contains(&path.path.segments[0].ident.to_string())
        }
        syn::Expr::MethodCall(call) => {
            let method = call.method.to_string();
            (call.args.is_empty() && FIELDS.contains(&method.as_str()))
                || (!SCALARS.contains(&method.as_str()) && reads_watched(&call.receiver, locals))
        }
        syn::Expr::Index(index) => reads_watched(&index.expr, locals),
        syn::Expr::Reference(reference) => reads_watched(&reference.expr, locals),
        syn::Expr::Paren(paren) => reads_watched(&paren.expr, locals),
        syn::Expr::Group(group) => reads_watched(&group.expr, locals),
        syn::Expr::Try(attempt) => reads_watched(&attempt.expr, locals),
        syn::Expr::Unary(unary) if matches!(unary.op, syn::UnOp::Deref(_)) => {
            reads_watched(&unary.expr, locals)
        }
        _ => false,
    }
}

/// Locals bound from a watched collection, to fixpoint: `let`,
/// `if let` / `while let`, `match` arms and `for` patterns whose
/// source reads one ([`reads_watched`]). Structural, so layout and
/// destructuring never hide an alias. Parameters named like a
/// [`FIELDS`] collection count as watched locals from the start.
struct Aliases {
    locals: BTreeSet<String>,
    grew: bool,
}

impl Aliases {
    fn bind(&mut self, pat: &syn::Pat, source: &syn::Expr) {
        if !reads_watched(source, &self.locals) {
            return;
        }
        for name in pat_bindings(pat) {
            if name != "self" && self.locals.insert(name) {
                self.grew = true;
            }
        }
    }
}

impl<'ast> syn::visit::Visit<'ast> for Aliases {
    fn visit_local(&mut self, local: &'ast syn::Local) {
        if let Some(init) = &local.init {
            self.bind(&local.pat, &init.expr);
        }
        syn::visit::visit_local(self, local);
    }
    fn visit_expr_let(&mut self, expr: &'ast syn::ExprLet) {
        self.bind(&expr.pat, &expr.expr);
        syn::visit::visit_expr_let(self, expr);
    }
    fn visit_expr_match(&mut self, expr: &'ast syn::ExprMatch) {
        for arm in &expr.arms {
            self.bind(&arm.pat, &expr.expr);
        }
        syn::visit::visit_expr_match(self, expr);
    }
    fn visit_expr_for_loop(&mut self, expr: &'ast syn::ExprForLoop) {
        self.bind(&expr.pat, &expr.expr);
        syn::visit::visit_expr_for_loop(self, expr);
    }
    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        // A projecting closure over a point lookup's element: its
        // parameters alias the nested collection.
        if PROJECTORS.contains(&call.method.to_string().as_str())
            && point_lookup_root(&call.receiver, &self.locals).is_some()
        {
            for arg in &call.args {
                if let syn::Expr::Closure(closure) = arg {
                    for input in &closure.inputs {
                        for name in pat_bindings(input) {
                            if name != "self" && self.locals.insert(name) {
                                self.grew = true;
                            }
                        }
                    }
                }
            }
        }
        syn::visit::visit_expr_method_call(self, call);
    }
}

/// The collection a walk's receiver names: a [`FIELDS`] member, a
/// watched local, or a zero-argument [`FIELDS`] accessor
/// (`partitions()`), seen through `&`, `*`, parentheses, `?` and
/// [`ADAPTERS`]. Anything else (a call with arguments, a scalar)
/// is not a collection the check names.
fn receiver_name(expr: &syn::Expr, locals: &BTreeSet<String>) -> Option<String> {
    match expr {
        syn::Expr::Field(field) => match &field.member {
            syn::Member::Named(ident) => {
                let name = ident.to_string();
                FIELDS.contains(&name.as_str()).then_some(name)
            }
            syn::Member::Unnamed(_) => None,
        },
        syn::Expr::Path(path) if path.qself.is_none() && path.path.segments.len() == 1 => {
            let name = path.path.segments[0].ident.to_string();
            locals.contains(&name).then_some(name)
        }
        syn::Expr::MethodCall(call) if call.args.is_empty() => {
            let method = call.method.to_string();
            if FIELDS.contains(&method.as_str()) {
                Some(method)
            } else if ADAPTERS.contains(&method.as_str()) || UNWRAPS.contains(&method.as_str()) {
                receiver_name(&call.receiver, locals).or_else(|| {
                    UNWRAPS
                        .contains(&method.as_str())
                        .then(|| point_lookup_root(&call.receiver, locals))
                        .flatten()
                })
            } else {
                None
            }
        }
        // `expect(msg)`, `unwrap_or(v)` and `unwrap_or_else(f)` unwrap
        // like `unwrap()`: through a point lookup they name the nested
        // collection.
        syn::Expr::MethodCall(call)
            if call.args.len() == 1
                && (call.method == "expect"
                    || call.method == "unwrap_or"
                    || call.method == "unwrap_or_else") =>
        {
            receiver_name(&call.receiver, locals)
                .or_else(|| point_lookup_root(&call.receiver, locals))
        }
        syn::Expr::Reference(reference) => receiver_name(&reference.expr, locals),
        syn::Expr::Paren(paren) => receiver_name(&paren.expr, locals),
        syn::Expr::Group(group) => receiver_name(&group.expr, locals),
        // `get(k)?` unwraps the point lookup like `unwrap()`.
        syn::Expr::Try(attempt) => receiver_name(&attempt.expr, locals)
            .or_else(|| point_lookup_root(&attempt.expr, locals)),
        syn::Expr::Unary(unary) if matches!(unary.op, syn::UnOp::Deref(_)) => {
            receiver_name(&unary.expr, locals)
        }
        _ => None,
    }
}

/// The watched collection an index bound measures: `<watched>.len()`,
/// a local bound from one (`let n = o.partitions.len()`), or either
/// inside arithmetic (`len() - 1`) or parentheses.
fn length_root(
    expr: &syn::Expr,
    locals: &BTreeSet<String>,
    lengths: &BTreeMap<String, String>,
) -> Option<String> {
    match expr {
        syn::Expr::MethodCall(call) if call.method == "len" && call.args.is_empty() => {
            receiver_name(&call.receiver, locals)
        }
        syn::Expr::Path(path) if path.qself.is_none() && path.path.segments.len() == 1 => lengths
            .get(&path.path.segments[0].ident.to_string())
            .cloned(),
        syn::Expr::Binary(binary)
            if matches!(
                binary.op,
                syn::BinOp::Add(_) | syn::BinOp::Sub(_) | syn::BinOp::Mul(_) | syn::BinOp::Div(_)
            ) =>
        {
            length_root(&binary.left, locals, lengths)
                .or_else(|| length_root(&binary.right, locals, lengths))
        }
        syn::Expr::Paren(paren) => length_root(&paren.expr, locals, lengths),
        syn::Expr::Group(group) => length_root(&group.expr, locals, lengths),
        _ => None,
    }
}

/// Token fallback for a macro body that does not parse as
/// expressions (`matches!(x, Pattern)`): flag `name . verb` and
/// `name ( ) . verb` token runs on a watched name. Tokens carry no
/// layout, so line breaks cannot hide the run.
fn token_walks(
    tokens: proc_macro2::TokenStream,
    locals: &BTreeSet<String>,
    found: &mut Vec<(String, usize)>,
) {
    use proc_macro2::{Delimiter, TokenTree};
    let trees: Vec<TokenTree> = tokens.into_iter().collect();
    for (at, tree) in trees.iter().enumerate() {
        match tree {
            TokenTree::Group(group) => token_walks(group.stream(), locals, found),
            TokenTree::Ident(ident) => {
                let name = ident.to_string();
                if !(FIELDS.contains(&name.as_str()) || locals.contains(&name)) {
                    continue;
                }
                let mut next = at + 1;
                if let Some(TokenTree::Group(call)) = trees.get(next)
                    && call.delimiter() == Delimiter::Parenthesis
                    && call.stream().is_empty()
                {
                    next += 1;
                }
                if let (Some(TokenTree::Punct(dot)), Some(TokenTree::Ident(verb))) =
                    (trees.get(next), trees.get(next + 1))
                    && dot.as_char() == '.'
                    && VERBS.contains(&verb.to_string().as_str())
                {
                    found.push((format!("{name}.{verb}"), verb.span().start().line));
                }
            }
            _ => {}
        }
    }
}

/// Check-1 hits over one parsed body: (label, body line). A label
/// is `receiver.verb` for a walk verb on a watched receiver, or
/// `for-in receiver` for a `for` loop directly over one. Macro
/// bodies are walked as expressions when they parse, else by the
/// token fallback.
struct Hits {
    locals: BTreeSet<String>,
    /// Locals bound from a watched length (`let n = x.len()`): an
    /// index loop bounded by one walks the collection.
    lengths: BTreeMap<String, String>,
    found: Vec<(String, usize)>,
}

impl<'ast> syn::visit::Visit<'ast> for Hits {
    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        let verb = call.method.to_string();
        if VERBS.contains(&verb.as_str())
            && let Some(receiver) = receiver_name(&call.receiver, &self.locals)
        {
            self.found.push((
                format!("{receiver}.{verb}"),
                call.method.span().start().line,
            ));
        }
        syn::visit::visit_expr_method_call(self, call);
    }
    fn visit_expr_for_loop(&mut self, expr: &'ast syn::ExprForLoop) {
        if let Some(receiver) = receiver_name(&expr.expr, &self.locals) {
            self.found.push((
                format!("for-in {receiver}"),
                expr.for_token.span.start().line,
            ));
        }
        // An index loop over a watched collection's length walks it
        // as surely as an iterator does, the length spelled directly,
        // through a length local or inside arithmetic.
        if let syn::Expr::Range(range) = &*expr.expr
            && let Some(end) = range.end.as_deref()
            && let Some(receiver) = length_root(end, &self.locals, &self.lengths)
        {
            self.found.push((
                format!("for-index {receiver}"),
                expr.for_token.span.start().line,
            ));
        }
        syn::visit::visit_expr_for_loop(self, expr);
    }
    fn visit_local(&mut self, local: &'ast syn::Local) {
        if let Some(init) = &local.init
            && let Some(collection) = length_root(&init.expr, &self.locals, &self.lengths)
        {
            for name in pat_bindings(&local.pat) {
                self.lengths.insert(name, collection.clone());
            }
        }
        syn::visit::visit_local(self, local);
    }
    fn visit_expr_while(&mut self, expr: &'ast syn::ExprWhile) {
        // `while i < x.len()` (or `x.len() > i`) walks by index.
        if let syn::Expr::Binary(binary) = &*expr.cond {
            let bound = match binary.op {
                syn::BinOp::Lt(_) | syn::BinOp::Le(_) | syn::BinOp::Ne(_) => {
                    length_root(&binary.right, &self.locals, &self.lengths)
                }
                syn::BinOp::Gt(_) | syn::BinOp::Ge(_) => {
                    length_root(&binary.left, &self.locals, &self.lengths)
                }
                _ => None,
            };
            if let Some(receiver) = bound {
                self.found.push((
                    format!("while-index {receiver}"),
                    expr.while_token.span.start().line,
                ));
            }
        }
        syn::visit::visit_expr_while(self, expr);
    }
    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        use syn::parse::Parser;
        let parsed = syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated
            .parse2(mac.tokens.clone());
        match parsed {
            Ok(exprs) => {
                for expr in &exprs {
                    syn::visit::Visit::visit_expr(self, expr);
                }
            }
            Err(_) => token_walks(mac.tokens.clone(), &self.locals, &mut self.found),
        }
    }
}

/// Check 1 over one body's source text: every walk the allow rows
/// for `(file, item)` do not name, plus the allow rows that matched
/// nothing (stale bounds fail too). The body is parsed with `syn`,
/// so line breaks, chain layout and destructuring never hide a
/// walk.
fn walk_hits(
    file: &str,
    item: &str,
    body: &str,
    allow: &[(&str, &str, &str, &str)],
) -> (Vec<(String, usize)>, Vec<String>) {
    let parsed: syn::Item = syn::parse_str(body)
        .unwrap_or_else(|error| panic!("d4: {file} {item} does not parse: {error}"));
    let mut aliases = Aliases {
        locals: FIELDS.iter().map(|field| (*field).to_string()).collect(),
        grew: true,
    };
    while aliases.grew {
        aliases.grew = false;
        syn::visit::Visit::visit_item(&mut aliases, &parsed);
    }
    let mut hits = Hits {
        locals: aliases.locals,
        lengths: BTreeMap::new(),
        found: Vec::new(),
    };
    syn::visit::Visit::visit_item(&mut hits, &parsed);
    let rows: Vec<&str> = allow
        .iter()
        .filter(|(f, i, _, _)| *f == file && *i == item)
        .map(|(_, _, label, _)| *label)
        .collect();
    let stale = rows
        .iter()
        .filter(|label| !hits.found.iter().any(|(hit, _)| hit == *label))
        .map(|label| (*label).to_string())
        .collect();
    let unlisted = hits
        .found
        .into_iter()
        .filter(|(hit, _)| !rows.contains(&hit.as_str()))
        .collect();
    (unlisted, stale)
}

#[test]
fn births_pinned_list_is_nonempty() {
    assert!(!PINNED.is_empty(), "D4 pins the Births closure by hand");
}

/// Split one `file|item` row.
fn split_pin(row: &str) -> (&str, &str) {
    row.split_once('|')
        .unwrap_or_else(|| panic!("d4: bad pin row {row:?}"))
}

#[test]
fn births_bodies_scan_no_growing_collection() {
    let mut violations = Vec::new();
    for row in PINNED {
        let (file, item) = split_pin(row);
        let (unlisted, stale) = walk_hits(file, item, item_body(file, item), ALLOW_VERBS);
        for (hit, line) in unlisted {
            violations.push(format!("{file} {item}:{line}: walks a collection ({hit})"));
        }
        for label in stale {
            violations.push(format!(
                "{file} {item}: allow row `{label}` matches no walk"
            ));
        }
    }
    let pinned: BTreeSet<&str> = PINNED.iter().copied().collect();
    for (file, item, label, _) in ALLOW_VERBS {
        if !pinned.contains(format!("{file}|{item}").as_str()) {
            violations.push(format!(
                "allow row {file} {item} `{label}` names no pinned body"
            ));
        }
    }
    assert!(
        violations.is_empty(),
        "collection walks in Births bodies (pin a bound or remove):\n{}",
        violations.join("\n")
    );
}

/// Negative controls for check 1: walks a line-local text scan
/// missed must fail the syn walk, whatever the layout.
#[test]
fn births_walk_check_refuses_planted_walks() {
    let planted = |body: &str| walk_hits("planted.rs", "planted", body, &[]).0;
    // A rustfmt-style multiline chain over a watched table.
    let multiline = "fn planted(&self) -> usize {\n    let scanned = self\n        .observed\n        .iter()\n        .filter(|(key, _)| key.1 != 0)\n        .count();\n    scanned\n}";
    assert_eq!(planted(multiline), vec![("observed.iter".to_string(), 4)]);
    // A destructuring alias walked by a `for` loop.
    let destructured = "fn planted(&self, key: u64) {\n    if let Some(rows) = self.observed.get(&key) {\n        for row in rows {\n            let _ = row;\n        }\n    }\n}";
    assert_eq!(planted(destructured), vec![("for-in rows".to_string(), 3)]);
    // The same alias, bound through the collection's accessor.
    let through = "fn planted(&self, key: u64) {\n    if let Some(rows) = self.domains.image_keys().get(&key) {\n        for row in rows {\n            let _ = row;\n        }\n    }\n}";
    assert_eq!(planted(through), vec![("for-in rows".to_string(), 3)]);
    // An accessor walked across lines, and a walk inside a macro.
    let accessor = "fn planted(o: &Observation) -> usize {\n    o\n        .partitions()\n        .iter()\n        .count()\n}";
    assert_eq!(planted(accessor), vec![("partitions.iter".to_string(), 4)]);
    let in_macro = "fn planted(&self) {\n    debug_assert!(self\n        .birth_retry\n        .values()\n        .all(|retry| retry.armed > 0));\n}";
    assert_eq!(
        planted(in_macro),
        vec![("birth_retry.values".to_string(), 4)]
    );
    // A macro body that does not parse as expressions (a match
    // guard) still trips through the token fallback.
    let guarded = "fn planted(&self) -> bool {\n    matches!(self\n        .observed\n        .iter()\n        .next(), Some(x) if x.1.len() > 0)\n}";
    assert_eq!(planted(guarded), vec![("observed.iter".to_string(), 4)]);
    // A scalar answer is no alias, and a field name reused by a
    // local is not the field.
    let scalar = "fn planted(&self) -> usize {\n    let n = self.observed.len();\n    let registration = row.registration.filter(|at| *at > 0);\n    n.max(registration.unwrap_or(0))\n}";
    assert_eq!(planted(scalar), Vec::<(String, usize)>::new());
    // The re-offer naming walk itself: the real body, without its
    // allow row, must fail.
    let file = "src/discovery/instances.rs";
    let item = "InstanceRouter::current_instances";
    let (unlisted, _) = walk_hits(file, item, item_body(file, item), &[]);
    assert!(
        unlisted.iter().any(|(hit, _)| hit == "partitions.iter"),
        "the naming walk trips check 1 without its row: {unlisted:?}"
    );
    // An allow row names exactly the walk it bounds: a matching row
    // clears it, a row for a walk the body lacks is stale.
    let rows = [
        ("planted.rs", "planted", "observed.iter", "planted bound"),
        (
            "planted.rs",
            "planted",
            "observed.keys",
            "planted stale row",
        ),
    ];
    let (unlisted, stale) = walk_hits("planted.rs", "planted", multiline, &rows);
    assert!(unlisted.is_empty(), "the matching row clears the walk");
    assert_eq!(stale, vec!["observed.keys".to_string()]);
    // A layout change never changes the verdict.
    let flat = "fn planted(&self) -> usize { let scanned = self.observed.iter().filter(|(key, _)| key.1 != 0).count(); scanned }";
    assert_eq!(planted(flat), vec![("observed.iter".to_string(), 1)]);
    // A point lookup's element walked directly through an unwrap,
    // or through `expect`, is the nested collection.
    let point = "fn planted(&self, key: u64) -> usize {\n    self.image_keys.get(&(key, 0)).unwrap().iter().count()\n}";
    assert_eq!(planted(point), vec![("image_keys.iter".to_string(), 2)]);
    let expect = "fn planted(&self, key: u64) -> usize {\n    self.image_keys\n        .get(&(key, 0))\n        .expect(\"present\")\n        .iter()\n        .count()\n}";
    assert_eq!(planted(expect), vec![("image_keys.iter".to_string(), 5)]);
    // ... or inside a projecting closure.
    let projected = "fn planted(&self, key: u64) -> usize {\n    self.image_keys\n        .get(&(key, 0))\n        .map(|keys| keys.iter().count())\n        .unwrap_or(0)\n}";
    assert_eq!(planted(projected), vec![("keys.iter".to_string(), 4)]);
    // An index loop over a watched length walks it.
    let indexed = "fn planted(o: &Observation) {\n    for i in 0..o.partitions.len() {\n        let _ = o.partitions[i];\n    }\n}";
    assert_eq!(
        planted(indexed),
        vec![("for-index partitions".to_string(), 2)]
    );
    // The adjacent spellings: an aliased length, arithmetic on the
    // length, a while index loop, and the unwrap_or / unwrap_or_else
    // / `?` projections of a point lookup.
    let aliased = "fn planted(o: &Observation) {\n    let n = o.partitions.len();\n    for i in 0..n {\n        let _ = o.partitions[i];\n    }\n}";
    assert_eq!(
        planted(aliased),
        vec![("for-index partitions".to_string(), 3)]
    );
    let arithmetic = "fn planted(o: &Observation) {\n    for i in 0..o.partitions.len() - 1 {\n        let _ = o.partitions[i];\n    }\n}";
    assert_eq!(
        planted(arithmetic),
        vec![("for-index partitions".to_string(), 2)]
    );
    let whiled = "fn planted(o: &Observation) {\n    let mut i = 0;\n    while i < o.partitions.len() {\n        i += 1;\n    }\n}";
    assert_eq!(
        planted(whiled),
        vec![("while-index partitions".to_string(), 3)]
    );
    let or = "fn planted(&self, key: u64, none: &Vec<u64>) -> usize {\n    self.image_keys.get(&(key, 0)).unwrap_or(none).iter().count()\n}";
    assert_eq!(planted(or), vec![("image_keys.iter".to_string(), 2)]);
    let or_else = "fn planted(&self, key: u64, none: &Vec<u64>) -> usize {\n    self.image_keys.get(&(key, 0)).unwrap_or_else(|| none).iter().count()\n}";
    assert_eq!(planted(or_else), vec![("image_keys.iter".to_string(), 2)]);
    let tried = "fn planted(&self, key: u64) -> Option<usize> {\n    Some(self.image_keys.get(&(key, 0))?.iter().count())\n}";
    assert_eq!(planted(tried), vec![("image_keys.iter".to_string(), 2)]);
    // The bare Option a point lookup or an end probe returns
    // iterates at most once: no walk.
    let option = "fn planted(&self, key: u64) -> usize {\n    let a = self.observed.get(&key).iter().count();\n    let b = self.observed.get(&key).into_iter().count();\n    a + b\n}";
    assert_eq!(planted(option), Vec::<(String, usize)>::new());
}

#[test]
fn births_closure_lists_every_direct_callee() {
    let pinned: BTreeSet<&str> = PINNED
        .iter()
        .map(|row| split_pin(row).1.rsplit("::").next().unwrap_or(row))
        .collect();
    let allowed: BTreeSet<&str> = ALLOW_NAMES.iter().copied().collect();
    let mut violations = Vec::new();
    for row in PINNED {
        let (file, item) = split_pin(row);
        let body = item_body(file, item);
        let stripped = strip_prose(body);
        for name in callee_names(&stripped) {
            if !pinned.contains(name.as_str()) && !allowed.contains(name.as_str()) {
                violations.push(format!("{file} {item} calls unlisted `{name}`"));
            }
        }
    }
    assert!(
        violations.is_empty(),
        "callees a pinned body names that are neither pinned nor allowlisted \
         (pin the function or allowlist the name with a reason):\n{}",
        violations.join("\n")
    );
}
