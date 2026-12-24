
/// One parsed call: the callee's last name, its argument count (None
/// when only the token fallback saw it) and its source position.
#[derive(Debug, Clone)]
struct Call {
    name: String,
    args: Option<usize>,
    at: (usize, usize),
}

/// One production function and the calls in its body (closures and
/// nested items included).
#[derive(Debug)]
struct Function {
    file: String,
    key: String,
    calls: Vec<Call>,
}

/// Whether a `cfg` predicate holds with `test` false: `Some(false)`
/// gates the item out of production, `None` is a predicate the census
/// cannot decide (a target or feature flag), treated as production.
fn cfg_without_test(meta: &syn::Meta) -> Option<bool> {
    match meta {
        syn::Meta::Path(path) if path.is_ident("test") => Some(false),
        syn::Meta::Path(_) | syn::Meta::NameValue(_) => None,
        syn::Meta::List(list) => {
            let nested = list
                .parse_args_with(
                    syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
                )
                .unwrap_or_else(|error| panic!("cfg predicate parses: {error}"));
            let values: Vec<Option<bool>> = nested.iter().map(cfg_without_test).collect();
            if list.path.is_ident("not") {
                values.first().copied().flatten().map(|value| !value)
            } else if list.path.is_ident("all") {
                if values.contains(&Some(false)) {
                    Some(false)
                } else if values.iter().all(|value| *value == Some(true)) {
                    Some(true)
                } else {
                    None
                }
            } else if list.path.is_ident("any") {
                if values.contains(&Some(true)) {
                    Some(true)
                } else if values.iter().all(|value| *value == Some(false)) {
                    Some(false)
                } else {
                    None
                }
            } else {
                None
            }
        }
    }
}

/// An item is test-only when one of its `cfg` attributes is false with
/// `test` false.
fn test_only(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("cfg")
            && cfg_without_test(
                &attr
                    .parse_args::<syn::Meta>()
                    .unwrap_or_else(|error| panic!("cfg attribute parses: {error}")),
            ) == Some(false)
    })
}

/// The `#[path = "..."]` of a module declaration.
fn path_attr(attrs: &[syn::Attribute]) -> Option<String> {
    attrs.iter().find_map(|attr| match &attr.meta {
        syn::Meta::NameValue(value) if value.path.is_ident("path") => match &value.value {
            syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(text),
                ..
            }) => Some(text.value()),
            _ => None,
        },
        _ => None,
    })
}

/// Collects the calls of one function body.
struct Calls(Vec<Call>);

impl Calls {
    fn push(&mut self, ident: &syn::Ident, args: Option<usize>) {
        let start = ident.span().start();
        self.0.push(Call {
            name: ident.to_string(),
            args,
            at: (start.line, start.column),
        });
    }

    /// Macro arguments that do not parse as expressions: a name
    /// followed by a parenthesised group is a call.
    fn tokens(&mut self, tokens: TokenStream) {
        let trees: Vec<TokenTree> = tokens.into_iter().collect();
        for (at, tree) in trees.iter().enumerate() {
            match tree {
                TokenTree::Group(group) => self.tokens(group.stream()),
                TokenTree::Ident(ident) => {
                    if let Some(TokenTree::Group(group)) = trees.get(at + 1)
                        && group.delimiter() == Delimiter::Parenthesis
                    {
                        self.push(ident, None);
                    } else if ident == "include"
                        && let Some(TokenTree::Punct(bang)) = trees.get(at + 1)
                        && bang.as_char() == '!'
                    {
                        let start = ident.span().start();
                        self.0.push(Call {
                            name: INCLUDE.to_string(),
                            args: None,
                            at: (start.line, start.column),
                        });
                    }
                }
                TokenTree::Punct(_) | TokenTree::Literal(_) => {}
            }
        }
    }
}

/// The attributes a statement carries (a test-gated statement inside a
/// production function is test code).
fn stmt_attrs(stmt: &syn::Stmt) -> &[syn::Attribute] {
    match stmt {
        syn::Stmt::Local(local) => &local.attrs,
        syn::Stmt::Macro(mac) => &mac.attrs,
        syn::Stmt::Item(item) => match item {
            syn::Item::Fn(item) => &item.attrs,
            syn::Item::Const(item) => &item.attrs,
            syn::Item::Static(item) => &item.attrs,
            syn::Item::Impl(item) => &item.attrs,
            syn::Item::Mod(item) => &item.attrs,
            syn::Item::Struct(item) => &item.attrs,
            syn::Item::Enum(item) => &item.attrs,
            syn::Item::Use(item) => &item.attrs,
            _ => &[],
        },
        syn::Stmt::Expr(expr, _) => match expr {
            syn::Expr::If(expr) => &expr.attrs,
            syn::Expr::Block(expr) => &expr.attrs,
            syn::Expr::Call(expr) => &expr.attrs,
            syn::Expr::MethodCall(expr) => &expr.attrs,
            syn::Expr::Macro(expr) => &expr.attrs,
            syn::Expr::Match(expr) => &expr.attrs,
            syn::Expr::Assign(expr) => &expr.attrs,
            syn::Expr::Return(expr) => &expr.attrs,
            syn::Expr::Let(expr) => &expr.attrs,
            syn::Expr::ForLoop(expr) => &expr.attrs,
            syn::Expr::While(expr) => &expr.attrs,
            syn::Expr::Loop(expr) => &expr.attrs,
            syn::Expr::Unsafe(expr) => &expr.attrs,
            _ => &[],
        },
    }
}

impl<'ast> Visit<'ast> for Calls {
    fn visit_stmt(&mut self, stmt: &'ast syn::Stmt) {
        if !test_only(stmt_attrs(stmt)) {
            syn::visit::visit_stmt(self, stmt);
        }
    }
    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        self.push(&call.method, Some(call.args.len()));
        syn::visit::visit_expr_method_call(self, call);
    }
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = &*call.func
            && let Some(last) = path.path.segments.last()
        {
            self.push(&last.ident, Some(call.args.len()));
        }
        syn::visit::visit_expr_call(self, call);
    }
    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        use syn::parse::Parser;
        if mac.path.is_ident("include")
            && let Some(last) = mac.path.segments.last()
        {
            let start = last.ident.span().start();
            self.0.push(Call {
                name: INCLUDE.to_string(),
                args: None,
                at: (start.line, start.column),
            });
            return;
        }
        match syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated
            .parse2(mac.tokens.clone())
        {
            Ok(exprs) => {
                for expr in &exprs {
                    self.visit_expr(expr);
                }
            }
            Err(_) => self.tokens(mac.tokens.clone()),
        }
    }
}

/// The type an impl block is for: its last path segment.
fn self_type(ty: &syn::Type) -> String {
    match ty {
        syn::Type::Path(path) => path
            .path
            .segments
            .last()
            .map(|segment| segment.ident.to_string())
            .unwrap_or_default(),
        syn::Type::Reference(reference) => self_type(&reference.elem),
        _ => "?".to_string(),
    }
}

/// The target of an `include!` of a generated test part.
fn test_part(mac: &syn::ItemMacro) -> Option<String> {
    let target = syn::parse2::<syn::LitStr>(mac.mac.tokens.clone())
        .ok()?
        .value();
    crate::test_support::split_sources::is_part_file(&target).then_some(target)
}

/// The directory of a source file (what its `include!` resolves against).
fn here_of(root: &Path, file: &str) -> PathBuf {
    root.join(file)
        .parent()
        .expect("a source file has a directory")
        .to_path_buf()
}

struct Walker {
    root: PathBuf,
    functions: Vec<Function>,
    /// Production files the walk parsed.
    files: BTreeSet<String>,
    /// Files reached only through a test-gated module declaration.
    test_files: BTreeSet<String>,
    /// Shapes the census cannot see through, named (fail closed).
    refusals: Vec<String>,
    /// Each parsed production file, for the syntactic owner checks.
    parsed: BTreeMap<String, syn::File>,
}

impl Walker {
    fn relative(&self, path: &Path) -> String {
        path.strip_prefix(&self.root)
            .unwrap_or(path)
            .to_string_lossy()
            .into_owned()
    }

    fn function(&mut self, file: &str, key: String, block: &syn::Block) {
        let mut calls = Calls(Vec::new());
        calls.visit_block(block);
        calls.0.sort_by_key(|call| call.at);
        if let Some(include) = calls.0.iter().find(|call| call.name == INCLUDE) {
            self.refusals.push(format!(
                "{key}: include! at line {} (its text is invisible to the census)",
                include.at.0
            ));
        }
        self.functions.push(Function {
            file: file.to_string(),
            key,
            calls: calls.0,
        });
    }

    /// Where a `mod name;` declaration's file is, and the directory its
    /// own children resolve against.
    fn module_file(module: &syn::ItemMod, here: &Path, dir: &Path) -> (PathBuf, PathBuf) {
        let name = module.ident.to_string();
        match path_attr(&module.attrs) {
            Some(custom) => {
                let path = here.join(custom);
                let child_dir = path
                    .parent()
                    .expect("a module file has a directory")
                    .to_path_buf();
                (path, child_dir)
            }
            None => {
                let flat = dir.join(format!("{name}.rs"));
                if flat.exists() {
                    (flat, dir.join(&name))
                } else {
                    (dir.join(&name).join("mod.rs"), dir.join(&name))
                }
            }
        }
    }

    /// Walk one source file: `dir` is where its child modules live.
    /// `test` marks a file reached only through a test-gated module:
    /// its children are recorded, its functions are not production.
    fn file(&mut self, path: &Path, dir: PathBuf, test: bool) {
        let rel = self.relative(path);
        let fresh = if test {
            self.test_files.insert(rel.clone())
        } else {
            self.files.insert(rel.clone())
        };
        assert!(fresh, "{rel} walked twice");
        let text = std::fs::read_to_string(path).unwrap_or_else(|error| panic!("{rel}: {error}"));
        let parsed = syn::parse_file(&text).unwrap_or_else(|error| panic!("{rel} parses: {error}"));
        let test = test || test_only(&parsed.attrs);
        let here = path
            .parent()
            .expect("a source file has a directory")
            .to_path_buf();
        self.items(&rel, &parsed.items, &here, &dir, test);
        if !test {
            self.parsed.insert(rel, parsed);
        }
    }

    /// `here` is the directory `#[path]` resolves against; `dir` the
    /// one plain `mod name;` resolves against.
    fn items(&mut self, file: &str, items: &[syn::Item], here: &Path, dir: &Path, test: bool) {
        for item in items {
            match item {
                syn::Item::Mod(module) => {
                    let test = test || test_only(&module.attrs);
                    match &module.content {
                        Some((_, inner)) => {
                            let nested = dir.join(module.ident.to_string());
                            let here = match path_attr(&module.attrs) {
                                Some(custom) => here.join(custom),
                                None => nested.clone(),
                            };
                            self.items(file, inner, &here, &here.clone(), test);
                        }
                        None => {
                            let (path, child_dir) = Self::module_file(module, here, dir);
                            if !path.exists() {
                                self.refusals.push(format!(
                                    "{file}: module {} at {} does not exist",
                                    module.ident,
                                    path.display()
                                ));
                                continue;
                            }
                            self.file(&path, child_dir, test);
                        }
                    }
                }
                // A test file cut into generated parts: walk each part
                // as text of the including module.
                syn::Item::Macro(mac)
                    if test && mac.mac.path.is_ident("include") && test_part(mac).is_some() =>
                {
                    let part = here_of(&self.root, file).join(test_part(mac).expect("guarded"));
                    let rel = self.relative(&part);
                    assert!(self.test_files.insert(rel.clone()), "{rel} walked twice");
                    let text = std::fs::read_to_string(&part)
                        .unwrap_or_else(|error| panic!("{rel}: {error}"));
                    let parsed = syn::parse_file(&text)
                        .unwrap_or_else(|error| panic!("{rel} parses: {error}"));
                    self.items(&rel, &parsed.items, here, dir, true);
                }
                // Any other item-level include! splices text the walk
                // never parses: refuse it, production or test. A part in
                // production code is refused too.
                syn::Item::Macro(mac) if mac.mac.path.is_ident("include") => {
                    self.refusals.push(format!(
                        "{file}: item-level include! (invisible to the census)"
                    ));
                }
                _ if test => {}
                syn::Item::Fn(function) if !test_only(&function.attrs) => {
                    self.function(
                        file,
                        format!("{file} {}", function.sig.ident),
                        &function.block,
                    );
                }
                syn::Item::Impl(block) if !test_only(&block.attrs) => {
                    let owner = self_type(&block.self_ty);
                    for inner in &block.items {
                        if let syn::ImplItem::Fn(method) = inner
                            && !test_only(&method.attrs)
                        {
                            self.function(
                                file,
                                format!("{file} {owner}::{}", method.sig.ident),
                                &method.block,
                            );
                        }
                    }
                }
                syn::Item::Trait(declared) if !test_only(&declared.attrs) => {
                    for inner in &declared.items {
                        if let syn::TraitItem::Fn(method) = inner
                            && !test_only(&method.attrs)
                            && let Some(block) = &method.default
                        {
                            self.function(
                                file,
                                format!("{file} {}::{}", declared.ident, method.sig.ident),
                                block,
                            );
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

/// The call name the visitor records for an `include!` (not an
/// identifier, so no real call can collide with it).
const INCLUDE: &str = "include!";

/// Every `.rs` file under `src/` that neither the production walk nor a
/// test-gated module declaration reaches, with the reason it is not a
/// module of the crate. The completeness check requires this list to
/// equal the unreached set exactly, so a file the census cannot reach
/// (an `include!` target, a module behind a shape the walk does not
/// follow) fails until it is named here.
const UNREACHED: &[(&str, &str)] = &[];

/// The crate walked from its library and binary roots.
fn walk() -> Walker {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut walker = Walker {
        root: root.clone(),
        functions: Vec::new(),
        files: BTreeSet::new(),
        test_files: BTreeSet::new(),
        refusals: Vec::new(),
        parsed: BTreeMap::new(),
    };
    for entry in ["src/lib.rs", "src/main.rs"] {
        let path = root.join(entry);
        let dir = path.parent().expect("src").to_path_buf();
        walker.file(&path, dir, false);
    }
    walker
}

/// Every production function of the crate (library and binary roots).
/// The walk fails closed: an `include!` or an unresolvable module is a
/// refusal, not a silent gap.
fn production_functions() -> Vec<Function> {
    let walker = walk();
    assert!(
        walker.refusals.is_empty(),
        "the census cannot see through:\n{}",
        walker.refusals.join("\n")
    );
    assert!(
        walker.files.contains("src/inventory/mod.rs")
            && walker.files.contains("src/inventory/driver.rs")
            && walker.files.contains("src/inventory/capture.rs")
            && walker
                .files
                .contains("src/discovery/inventory_coordinator.rs")
            && walker
                .files
                .contains("src/inventory/semantics/joint/machine.rs"),
        "the walk reaches the terminal files: {} files",
        walker.files.len()
    );
    let mut functions = walker.functions;
    for function in &mut functions {
        function.key = function
            .key
            .replacen(&function.file, &row_file(&function.file), 1);
    }
    functions
}

/// The file a row means by `file`: the row files stand for everything
/// later split out of them.
fn row_file(file: &str) -> String {
    let named: Vec<&str> = COMMIT_ROWS
        .iter()
        .map(|(key, ..)| *key)
        .chain(PRIMITIVE_ROWS.iter().map(|(key, _)| *key))
        .map(|key| key.split(' ').next().expect("a row key names its file"))
        .collect();
    crate::test_support::split_sources::named_owner(file, &named)
}

/// Every `.rs` file under `dir`, relative to `root`.
fn rust_files(root: &Path, dir: &Path, out: &mut BTreeSet<String>) {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .unwrap_or_else(|error| panic!("{}: {error}", dir.display()))
        .map(|entry| entry.expect("a directory entry").path())
        .collect();
    entries.sort();
    for path in entries {
        let kind = std::fs::symlink_metadata(&path).expect("metadata");
        if kind.is_dir() {
            rust_files(root, &path, out);
        } else if kind.is_file() && path.extension().is_some_and(|ext| ext == "rs") {
            out.insert(
                path.strip_prefix(root)
                    .expect("under the root")
                    .to_string_lossy()
                    .into_owned(),
            );
        }
    }
}

/// The census reaches the whole crate: every `.rs` under `src/` is a
/// walked production file, a file behind a test-gated module, or a row
/// of [`UNREACHED`] with its reason (and every row is still unreached).
#[test]
fn census_walk_reaches_every_source_file() {
    let walker = walk();
    assert!(walker.refusals.is_empty(), "{:?}", walker.refusals);
    let mut all = BTreeSet::new();
    rust_files(&walker.root, &walker.root.join("src"), &mut all);
    let unreached = unreached_files(&walker, &all);
    let listed: BTreeSet<String> = UNREACHED.iter().map(|(file, _)| file.to_string()).collect();
    assert!(
        UNREACHED
            .iter()
            .all(|(_, reason)| !reason.trim().is_empty()),
        "every unreached row names its reason"
    );
    assert_eq!(
        unreached, listed,
        "unreached source files must equal the reasoned list"
    );
    assert!(
        walker.files.len() > 100,
        "the production walk is not trivially small: {}",
        walker.files.len()
    );
}

/// Source files neither walked as production nor reached behind a
/// test-gated module.
fn unreached_files(walker: &Walker, all: &BTreeSet<String>) -> BTreeSet<String> {
    all.iter()
        .filter(|file| !walker.files.contains(*file) && !walker.test_files.contains(*file))
        .cloned()
        .collect()
}

/// The completeness check names an orphan (planted control, must be
/// RED): a file that is neither walked nor behind a test-gated module
/// is unreached, and a walked or test file is not.
#[test]
fn census_completeness_names_an_orphan_file() {
    let mut walker = Walker {
        root: PathBuf::from(env!("CARGO_MANIFEST_DIR")),
        functions: Vec::new(),
        files: BTreeSet::new(),
        test_files: BTreeSet::new(),
        refusals: Vec::new(),
        parsed: BTreeMap::new(),
    };
    walker.files.insert("src/walked.rs".to_string());
    walker.test_files.insert("src/walked_tests.rs".to_string());
    let all: BTreeSet<String> = ["src/walked.rs", "src/walked_tests.rs", "src/orphan.rs"]
        .into_iter()
        .map(str::to_string)
        .collect();
    assert_eq!(
        unreached_files(&walker, &all),
        BTreeSet::from(["src/orphan.rs".to_string()])
    );
}

/// The walk fails closed (planted controls, must be RED): an item-level
/// or in-body `include!`, and a module whose file is missing.
#[test]
fn census_walk_refuses_what_it_cannot_see() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut walker = Walker {
        root: root.clone(),
        functions: Vec::new(),
        files: BTreeSet::new(),
        test_files: BTreeSet::new(),
        refusals: Vec::new(),
        parsed: BTreeMap::new(),
    };
    let planted: syn::File = syn::parse_str(
        "include!(\"generated.rs\");\nmod missing_child_for_census;\nfn f() { let x = include!(\"body.rs\"); }\nfn g() { debug_assert!(include!(\"inner.rs\")); }",
    )
    .expect("the plant parses");
    let here = root.join("src/inventory");
    walker.items(
        "src/inventory/planted.rs",
        &planted.items,
        &here,
        &here,
        false,
    );
    assert_eq!(
        walker.refusals,
        vec![
            "src/inventory/planted.rs: item-level include! (invisible to the census)".to_string(),
            format!(
                "src/inventory/planted.rs: module missing_child_for_census at {} does not exist",
                here.join("missing_child_for_census")
                    .join("mod.rs")
                    .display()
            ),
            "src/inventory/planted.rs f: include! at line 3 (its text is invisible to the census)"
                .to_string(),
            "src/inventory/planted.rs g: include! at line 4 (its text is invisible to the census)"
                .to_string(),
        ]
    );

    // A generated part is walked behind a test gate only; any other
    // include! is refused there too.
    walker.refusals.clear();
    let part = "terminal_owner_guard_tests/part_001.rs";
    let planted: syn::File = syn::parse_str(&format!(
        "include!(\"{part}\");\n#[cfg(test)]\nmod tests {{ include!(\"generated.rs\"); include!(\"{part}\"); }}"
    ))
    .expect("the plant parses");
    walker.items(
        "src/inventory/planted.rs",
        &planted.items,
        &here,
        &here,
        false,
    );
    assert_eq!(
        walker.refusals,
        vec!["src/inventory/planted.rs: item-level include! (invisible to the census)"; 2]
    );
    assert_eq!(
        walker.test_files,
        BTreeSet::from([format!("src/inventory/{part}")])
    );
}

/// The coordinator's commit entry points (any receiver, crate-wide).
const COORDINATOR_COMMITS: &[&str] = &[
    "commit_batch",
    "commit_batch_with_semantics",
    "commit_batch_with_acquisition",
];

/// The pass driver's commit methods: a call with at least one argument
/// in the inventory sources (a zero-argument `commit()` there is an
/// output file's). Wrapper rows' names match the same way: they are
/// inventory methods.
const DRIVER_COMMITS: &[&str] = &["commit", "poll_commit", "poll_commit_with_acquisition"];

/// The calls that are the one terminal owner: the owner itself and the
/// pass driver's settle hook, whose production body is the owner's
/// direct-stop path.
const OWNER_CALLS: &[&str] = &["own_terminal_joint_publications", "settle_joint_finish"];

/// The hold and abandon primitives.
const PRIMITIVES: &[&str] = &[
    "hold_joint_lane_for_exit",
    "hold_for_exit",
    "abandon_unfinished_joint_publication",
    "abandon_ownerless_joint_publication",
];

/// How one commit-calling function relates to the terminal owner.
#[derive(Debug, Clone, Copy)]
enum Row {
    /// Live, non-terminal commits: a standing publication refuses
    /// them and the next pass (or the terminal owner) resolves it.
    Live { calls: usize },
    /// The function calls the owner first: exactly `before` commits
    /// precede the first owner call (live ones, with the reason) and
    /// `after` follow it.
    Owned { before: usize, after: usize },
    /// Every production call of this function's name sits in one of
    /// `by`, after that caller's first owner call, or in a `by` caller
    /// with no owner call whose own calls are all dominated the same
    /// way (the final dispatcher's legs).
    Dominated {
        calls: usize,
        by: &'static [&'static str],
    },
    /// A commit wrapper: its name is a commit entry, so its callers
    /// are rows too.
    Wrapper { calls: usize, name: &'static str },
    /// The commits follow a hold/abandon primitive call in the same
    /// function (the total abandon leaves nothing standing).
    AfterAbandon { calls: usize },
}

/// Every production function that calls a commit entry point, with its
/// kind and the reason it is safe. Keys are `file Type::fn` or
/// `file fn`.
const COMMIT_ROWS: &[(&str, Row, &str)] = &[
    (
        "src/inventory/terminal.rs finish_failed_startup_guarded",
        Row::Live { calls: 1 },
        "failed startup: the run ends before any semantic lane seals, so no Joint publication can stand",
    ),
    (
        "src/inventory/driver.rs ClassicDriver::commit_tail_disclosure",
        Row::Dominated {
            calls: 1,
            by: &[
                "src/inventory/driver.rs ClassicDriver::commit_terminal_disclosures_for_final",
                "src/inventory/driver.rs ClassicDriver::commit_scan_terminal_disclosures",
                "src/inventory/driver.rs ClassicDriver::commit_reclaim_stall_disclosure",
                "src/inventory/driver.rs ClassicDriver::commit_retry_unarmed_disclosure",
                "src/inventory/driver.rs ClassicDriver::commit_settled_aggregate_disclosure",
            ],
        },
        "a final dispatcher leg: its legs run only from the dispatcher, after its owner pass",
    ),
    (
        "src/inventory/driver.rs ClassicDriver::run_semantic_terminal_sequence",
        Row::Live { calls: 2 },
        "a non-Joint lane's drain (it returns unless the seated lane is live and not Joint); a standing winding publication refuses the commit, its gap stages, and the final dispatcher publishes it after its owner pass",
    ),
    (
        "src/inventory/driver.rs ClassicDriver::commit_with_acquisition",
        Row::Wrapper {
            calls: 1,
            name: "commit_with_acquisition",
        },
        "the driver's coordinator commit; its callers are rows",
    ),
    (
        "src/inventory/driver.rs ClassicDriver::hold_joint_lane_for_exit",
        Row::AfterAbandon { calls: 2 },
        "the exit hold's abandon and forced-finish commits follow its total abandon",
    ),
    (
        "src/inventory/driver.rs ClassicDriver::poll_joint_commit_path",
        Row::Live { calls: 1 },
        "the live Joint commit path: a legacy commit beside the machine between passes",
    ),
    (
        "src/inventory/driver.rs ClassicDriver::hold_joint_commit_lane_and_publish",
        Row::AfterAbandon { calls: 1 },
        "a refused live Joint commit: the lane is held (total abandon) before the commit",
    ),
    (
        "src/inventory/driver.rs ClassicDriver::poll_commit_with_acquisition",
        Row::Wrapper {
            calls: 1,
            name: "poll_commit_with_acquisition",
        },
        "the pass driver's poll with an acquisition",
    ),
    (
        "src/inventory/driver.rs ClassicDriver::on_tick_with_acquisition",
        Row::Live { calls: 2 },
        "the live tick's staged commits between passes: a standing publication refuses them and the next tick retries",
    ),
    (
        "src/inventory/driver.rs ClassicDriver::wind_down_installed_promotion",
        Row::Live { calls: 1 },
        "a live promotion wind-down's stale staged retry: a standing publication refuses it and the next tick retries",
    ),
    (
        "src/inventory/driver.rs ClassicDriver::snapshot_identity_summary_for_final",
        Row::Live { calls: 1 },
        "a staged identity gap committed ahead of the final dispatcher: a standing publication refuses it (the result is discarded) and the dispatcher publishes it after its owner pass",
    ),
    (
        "src/inventory/seal.rs commit_semantic_finish",
        Row::Wrapper {
            calls: 1,
            name: "commit_semantic_finish",
        },
        "the semantic finish commit; its callers are rows",
    ),
    (
        "src/inventory/driver.rs ClassicDriver::commit",
        Row::Wrapper {
            calls: 1,
            name: "commit",
        },
        "the pass driver's commit method",
    ),
    (
        "src/inventory/driver.rs ClassicDriver::poll_commit",
        Row::Wrapper {
            calls: 1,
            name: "poll_commit",
        },
        "the pass driver's poll method",
    ),
    (
        "src/inventory/capture.rs PassDriver::poll_commit",
        Row::Wrapper {
            calls: 1,
            name: "poll_commit",
        },
        "the pass driver trait's default poll",
    ),
    (
        "src/inventory/capture.rs PassDriver::poll_commit_with_acquisition",
        Row::Wrapper {
            calls: 1,
            name: "poll_commit_with_acquisition",
        },
        "the pass driver trait's default poll with an acquisition",
    ),
    (
        "src/inventory/capture.rs poll_retained_classic",
        Row::Dominated {
            calls: 5,
            by: &["src/inventory/driver.rs ClassicDriver::consume_retained_run_with_bound"],
        },
        "the retained drain: polled only by the retained entry, after its owner pass",
    ),
    (
        "src/inventory/capture.rs wait_for_publication",
        Row::Live { calls: 1 },
        "the live loop's publication wait between passes: a pending publication is polled to completion here, never committed past",
    ),
    (
        "src/inventory/capture.rs run_classic_finalizing",
        Row::Owned {
            before: 1,
            after: 2,
        },
        "the live cgroup-cancel commit precedes the stop; the terminal commits follow the settle hook (the direct-stop owner)",
    ),
    (
        "src/inventory/semantics.rs AttestedSemanticLane::commit_drained_batch",
        Row::Live { calls: 1 },
        "a non-Joint lane's drained batch beside its stop: a standing Joint publication refuses it, the gap stages, and the final dispatcher publishes it after its owner pass",
    ),
];

/// Every production function that calls a hold/abandon primitive.
const PRIMITIVE_ROWS: &[(&str, &str)] = &[
    (
        "src/inventory/driver.rs ClassicDriver::hold_joint_lane_for_exit",
        "the exit hold itself: the total abandon, then its commit",
    ),
    (
        "src/inventory/driver.rs LaneSeat::hold_for_exit",
        "the one way a seated or winding lane reaches the exit hold",
    ),
    (
        "src/inventory/driver.rs ClassicDriver::step_begun_joint_finish_with_warn",
        "a begun finish that refused or latched is held",
    ),
    (
        "src/inventory/driver.rs ClassicDriver::begin_final_joint_finish",
        "a finish that cannot begin is held",
    ),
    (
        "src/inventory/driver.rs ClassicDriver::escalate_joint_finish",
        "the settle escalation holds the seated lane",
    ),
    (
        "src/inventory/driver.rs ClassicDriver::hold_joint_commit_lane_and_publish",
        "a refused live Joint commit holds its lane",
    ),
    (
        "src/inventory/driver.rs ClassicDriver::step_not_begun_joint_finish",
        "a finish that never began is held",
    ),
    (
        "src/inventory/driver.rs ClassicDriver::wind_down_installed_promotion",
        "a winding that cannot hand off is held",
    ),
    (
        "src/inventory/driver.rs ClassicDriver::own_terminal_joint_publications",
        "the one terminal owner: the ownerless arm and its backstop",
    ),
    (
        "src/inventory/driver.rs ClassicDriver::abandon_owned_publication_at_drop",
        "the owner's drop arm",
    ),
    (
        "src/inventory/driver.rs ClassicDriver::hold_winding_finish_for_exit",
        "the owner's winding hold",
    ),
    (
        "src/inventory/driver.rs ClassicDriver::hold_seated_lane_for_retained_stuck",
        "the owner's retained stuck hold",
    ),
    (
        "src/inventory/semantics/joint/machine.rs LiveJointMachine::rearm_after_running_refusal",
        "the live re-arm recovery: the lane-owned total abandon of a stuck session",
    ),
];

/// The commit entry names: the coordinator's, the driver's, and every
/// wrapper row's.
fn commit_calls<'a>(function: &'a Function, wrappers: &[&str]) -> Vec<&'a Call> {
    function
        .calls
        .iter()
        .filter(|call| {
            COORDINATOR_COMMITS.contains(&call.name.as_str())
                || ((DRIVER_COMMITS.contains(&call.name.as_str())
                    || wrappers.contains(&call.name.as_str()))
                    && function.file.starts_with("src/inventory/")
                    && call.args.is_none_or(|args| args >= 1))
        })
        .collect()
}

/// The function name of a census key.
fn fn_name(key: &str) -> &str {
    key.rsplit([' ', ':']).next().unwrap_or_default()
}

/// Every production call of `name`: its caller and position.
fn call_sites<'a>(functions: &'a [Function], name: &str) -> Vec<(&'a Function, (usize, usize))> {
    functions
        .iter()
        .flat_map(|caller| {
            caller
                .calls
                .iter()
                .filter(move |call| call.name == name)
                .map(move |call| (caller, call.at))
        })
        .collect()
}

/// Whether the call at `at` in `caller` runs only after the owner:
/// `caller` is one of `by` and either calls the owner before `at`, or
/// has no owner call and every call of `caller` is itself dominated.
fn dominated_site(
    functions: &[Function],
    caller: &Function,
    at: (usize, usize),
    by: &[&str],
    depth: usize,
) -> bool {
    if !by.contains(&caller.key.as_str()) {
        return false;
    }
    match first_owner(caller) {
        Some(owner) => owner < at,
        None => {
            let sites = call_sites(functions, fn_name(&caller.key));
            depth > 0
                && !sites.is_empty()
                && sites
                    .into_iter()
                    .all(|(outer, at)| dominated_site(functions, outer, at, by, depth - 1))
        }
    }
}

fn first_owner(function: &Function) -> Option<(usize, usize)> {
    function
        .calls
        .iter()
        .find(|call| OWNER_CALLS.contains(&call.name.as_str()))
        .map(|call| call.at)
}
