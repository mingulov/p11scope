//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/diff/input.rs

use super::*;

/// Typed conversion deliberately names fields in errors and never includes
/// untrusted field contents. Unknown bounded fields are discarded here.
pub(super) struct Object<'a> {
    pub(super) fields: &'a Map<String, Value>,
    pub(super) path: String,
}
impl<'a> Object<'a> {
    pub(super) fn new(value: &'a Value, path: impl Into<String>) -> Result<Self> {
        let path = path.into();
        let fields = value
            .as_object()
            .with_context(|| format!("{path}: expected object"))?;
        Ok(Self { fields, path })
    }
    pub(super) fn field(&self, key: &str) -> String {
        format!("{}.{key}", self.path)
    }
    pub(super) fn value(&self, key: &str) -> Result<&'a Value> {
        self.fields
            .get(key)
            .with_context(|| format!("{}: missing required field", self.field(key)))
    }
    pub(super) fn object(&self, key: &str) -> Result<Object<'a>> {
        Object::new(self.value(key)?, self.field(key))
    }
    pub(super) fn optional_object(&self, key: &str, nullable: bool) -> Result<Option<Object<'a>>> {
        match self.fields.get(key) {
            None => Ok(None),
            Some(Value::Null) if nullable => Ok(None),
            Some(v) => Object::new(v, self.field(key)).map(Some),
        }
    }
    pub(super) fn text(&self, key: &str) -> Result<String> {
        self.value(key)?
            .as_str()
            .map(str::to_owned)
            .with_context(|| format!("{}: expected string", self.field(key)))
    }
    pub(super) fn text_null(&self, key: &str) -> Result<Option<String>> {
        if self.value(key)?.is_null() {
            Ok(None)
        } else {
            self.text(key).map(Some)
        }
    }
    pub(super) fn uint(&self, key: &str) -> Result<u64> {
        self.value(key)?
            .as_u64()
            .with_context(|| format!("{}: expected u64", self.field(key)))
    }
    pub(super) fn uint32(&self, key: &str) -> Result<u32> {
        u32::try_from(self.uint(key)?).with_context(|| format!("{}: u32 overflow", self.field(key)))
    }
    pub(super) fn int(&self, key: &str) -> Result<i64> {
        self.value(key)?
            .as_i64()
            .with_context(|| format!("{}: expected i64", self.field(key)))
    }
    pub(super) fn uint_null(&self, key: &str) -> Result<Option<u64>> {
        if self.value(key)?.is_null() {
            Ok(None)
        } else {
            self.uint(key).map(Some)
        }
    }
    pub(super) fn boolean(&self, key: &str) -> Result<bool> {
        self.value(key)?
            .as_bool()
            .with_context(|| format!("{}: expected boolean", self.field(key)))
    }
    pub(super) fn bool_null(&self, key: &str) -> Result<Option<bool>> {
        if self.value(key)?.is_null() {
            Ok(None)
        } else {
            self.boolean(key).map(Some)
        }
    }
    pub(super) fn array(&self, key: &str) -> Result<&'a Vec<Value>> {
        self.value(key)?
            .as_array()
            .with_context(|| format!("{}: expected array", self.field(key)))
    }
    pub(super) fn strings(&self, key: &str) -> Result<Vec<String>> {
        self.array(key)?
            .iter()
            .enumerate()
            .map(|(i, v)| {
                v.as_str()
                    .map(str::to_owned)
                    .with_context(|| format!("{}[{i}]: expected string", self.field(key)))
            })
            .collect()
    }
    pub(super) fn label(&self, key: &str, known: &[&str]) -> Result<Label> {
        let raw = self.text(key)?;
        Ok(Label {
            known: known.contains(&raw.as_str()),
            raw,
        })
    }
    pub(super) fn label_null(&self, key: &str, known: &[&str]) -> Result<Option<Label>> {
        if self.value(key)?.is_null() {
            Ok(None)
        } else {
            self.label(key, known).map(Some)
        }
    }
    pub(super) fn optional_label(&self, key: &str, known: &[&str]) -> Result<Option<Label>> {
        if self.fields.contains_key(key) {
            self.label(key, known).map(Some)
        } else {
            Ok(None)
        }
    }
    pub(super) fn u64_map(&self, key: &str) -> Result<BTreeMap<String, u64>> {
        let o = self.object(key)?;
        o.u64_map_fields()
    }
    pub(super) fn u64_map_fields(&self) -> Result<BTreeMap<String, u64>> {
        self.fields
            .iter()
            .map(|(k, v)| {
                v.as_u64()
                    .map(|n| (k.clone(), n))
                    .with_context(|| format!("{}: expected u64 values", self.path))
            })
            .collect()
    }
}

pub(super) const ADMISSION: &[&str] = &["admitted", "refused", "unresolved"];
pub(super) const UNKNOWN_REASONS: &[&str] = &[
    "scan_only",
    "not_admitted",
    "not_attached",
    "attach_failed",
    "identity_unavailable",
    "capacity_limited",
    "loss",
    "retired_before_coverage",
    "use_before_admission",
    "caller_exited_before_match",
    "pending_first_use",
    "uncounted",
    "scope_membership_unproven",
];
pub(super) const SEMANTICS: &[&str] = &[
    "observed",
    "unknown (semantic capture withheld)",
    "unknown (unauthoritative module)",
    "unknown (ambiguous descriptor)",
    "unknown (count-only slot)",
    "unknown (no operation evidence)",
    "unknown (same-file double-load)",
];

pub(super) fn convert_snapshot(value: &Value, limits: InputLimits) -> Result<Snapshot> {
    let root = Object::new(value, "root")?;
    let schema = root.text("schema")?;
    ensure!(
        schema == "p11scope/inventory/v1",
        "root.schema: unsupported schema {}; {}",
        crate::render::render_found_schema(&schema),
        diff_schema_remedy(&schema),
    );
    let mut rows = 0usize;
    for key in ["callers", "modules", "edges", "gaps"] {
        rows = rows
            .checked_add(root.array(key)?.len())
            .context("inventory row limit overflow")?;
    }
    ensure!(
        rows <= limits.rows,
        "inventory row limit exceeded ({})",
        limits.rows
    );
    let mut caller_ids = BTreeMap::new();
    let mut callers = Vec::new();
    for (i, v) in root.array("callers")?.iter().enumerate() {
        let o = Object::new(v, format!("callers[{i}]"))?;
        ensure!(
            caller_ids.insert(o.text("id")?, i).is_none(),
            "callers[{i}]: duplicate caller id"
        );
        callers.push(parse_caller(&o)?);
    }
    let mut module_ids = BTreeMap::new();
    let mut modules = Vec::new();
    for (i, v) in root.array("modules")?.iter().enumerate() {
        let o = Object::new(v, format!("modules[{i}]"))?;
        ensure!(
            module_ids.insert(o.text("id")?, i).is_none(),
            "modules[{i}]: duplicate module id"
        );
        modules.push(parse_module(&o)?);
    }
    let mut pairs = BTreeSet::new();
    let mut edges = Vec::new();
    for (i, v) in root.array("edges")?.iter().enumerate() {
        let o = Object::new(v, format!("edges[{i}]"))?;
        let caller = resolve(&o, "caller", &caller_ids)?;
        let module = resolve(&o, "module", &module_ids)?;
        ensure!(
            pairs.insert((caller, module)),
            "edges[{i}]: duplicate edge pair"
        );
        edges.push(parse_edge(&o, caller, module)?);
    }
    let budgets_object = root.object("budgets")?;
    // Era before links: a pre-fold file never folded, so a dangling
    // label-shaped link there is corruption and stays strict below.
    // Both markers live outside the gaps array, so this needs no gap
    // state.
    let pre_fold = is_pre_fold_input(&root, &budgets_object)?;
    let mut gap_links_dropped = 0usize;
    let mut gaps = Vec::new();
    for (i, v) in root.array("gaps")?.iter().enumerate() {
        let o = Object::new(v, format!("gaps[{i}]"))?;
        let repeats = if o.fields.contains_key("repeats") {
            o.uint("repeats")?
        } else {
            1
        };
        ensure!(repeats >= 1, "gaps[{i}].repeats: expected positive count");
        let budget = if o.value("budget")?.is_null() {
            None
        } else {
            let b = o.object("budget")?;
            Some(Refusal {
                resource: b.text("resource")?,
                limit: b.uint("limit")?,
                requested: b.uint("requested")?,
            })
        };
        let pid = o
            .uint_null("pid")?
            .map(u32::try_from)
            .transpose()
            .with_context(|| format!("gaps[{i}].pid: u32 overflow"))?;
        let (caller, caller_dropped) = resolve_gap_link(&o, "caller", &caller_ids, pre_fold, true)?;
        let (module, module_dropped) =
            resolve_gap_link(&o, "module", &module_ids, pre_fold, false)?;
        gap_links_dropped += usize::from(caller_dropped) + usize::from(module_dropped);
        gaps.push(Gap {
            caller,
            module,
            pid,
            subject: o.text("subject")?,
            reason: o.text("reason")?,
            budget,
            repeats,
        });
    }
    let c = root.object("clock")?;
    let clock = Clock {
        basis: c.text("basis")?,
        unit: c.text("unit")?,
    };
    let mut limitations = Vec::new();
    if clock.basis != "CLOCK_MONOTONIC" {
        limitations.push("unknown_clock_basis".to_owned());
    }
    if clock.unit != "ns" {
        limitations.push("unknown_clock_unit".to_owned());
    }
    if callers
        .iter()
        .any(|c| c.start_time_unit != "clock_ticks_since_boot")
    {
        limitations.push("unknown_start_time_unit".to_owned());
    }
    let pid_namespace = root
        .optional_object("pid_namespace", false)?
        .map(|p| {
            Ok::<_, anyhow::Error>(PidNamespace {
                observer: p.label("observer", &["initial", "nested", "unknown"])?,
                kernel_pids: p.label("kernel_pids", &["initial"])?,
                proc_pids: p.label("proc_pids", &["observer", "foreign"])?,
            })
        })
        .transpose()?;
    Ok(Snapshot {
        scope: root.text("scope")?,
        clock,
        observation: parse_observation(&root.object("observation")?)?,
        budgets: parse_budgets(&budgets_object)?,
        pid_namespace,
        callers,
        modules,
        edges,
        gaps,
        gaps_suppressed: root.uint("gaps_suppressed")?,
        gap_links_dropped,
        limitations,
        pre_fold_input: pre_fold,
    })
}

/// The right next step for a refused input: profiles convert through
/// `inventory cbom`, while metrics output has no inventory rows at all
/// and needs fresh inventory captures for both sides.
pub(super) fn diff_schema_remedy(schema: &str) -> &'static str {
    if schema == "p11scope/observed-profile/v3-metrics" {
        "metrics output has no inventory rows; capture an inventory for each side instead"
    } else {
        "inventory diff compares inventories; use `inventory cbom` for profiles"
    }
}

/// A pre-fold inventory predates the departed-caller fold: no module
/// carries the `departed_use` key (a current writer always emits it,
/// null when nothing folded) and `budgets.callers` carries no
/// `retired_with_calls` counter. Both markers must be absent together:
/// an empty module list alone never makes a current file pre-fold.
pub(super) fn is_pre_fold_input(root: &Object<'_>, budgets: &Object<'_>) -> Result<bool> {
    let folded = root
        .array("modules")?
        .iter()
        .filter_map(|module| module.as_object())
        .any(|module| module.contains_key("departed_use"));
    let retired = budgets
        .object("callers")?
        .fields
        .contains_key("retired_with_calls");
    Ok(!folded && !retired)
}
pub(super) fn resolve(o: &Object<'_>, key: &str, ids: &BTreeMap<String, usize>) -> Result<usize> {
    ids.get(&o.text(key)?)
        .copied()
        .with_context(|| format!("{}: dangling reference", o.field(key)))
}
/// Gap subject links are best-effort across the fold, and strict
/// everywhere else. The contract keeps gaps naming a folded caller by
/// label after its live row is gone, so in a current-era file a
/// dangling caller id in `c`-label shape drops its link instead of
/// refusing the file (the gap keeps its pid, subject and reason; the
/// drop counts in [`Snapshot::gap_links_dropped`]). Module rows never
/// fold, so module links always resolve strictly, as does every link
/// in a pre-fold file — which by definition never folded — and every
/// edge link (edges define the compared groups). Returns the resolved
/// link and whether it dropped.
pub(super) fn resolve_gap_link(
    o: &Object<'_>,
    key: &str,
    ids: &BTreeMap<String, usize>,
    pre_fold_input: bool,
    caller_link: bool,
) -> Result<(Option<usize>, bool)> {
    if o.value(key)?.is_null() {
        return Ok((None, false));
    }
    let id = o.text(key)?;
    let lenient = caller_link
        && !pre_fold_input
        && id.len() > 1
        && id.as_bytes()[0] == b'c'
        && id.as_bytes()[1..].iter().all(u8::is_ascii_digit);
    if lenient {
        let link = ids.get(&id).copied();
        let dropped = link.is_none();
        Ok((link, dropped))
    } else {
        resolve(o, key, ids).map(|link| (Some(link), false))
    }
}
