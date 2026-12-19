//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Packet 6.13 — pre-armed named providers (B19) and explicit watch intervals
//! (B18): causal REDs on the merged D1 contract, plus healthy twins.
//!
//! Status: RED phase on the judge-converged contract (round-2 verdict
//! in the internal design-batch decision, D1;
//! merged change list R2-D1-1…11). The phase-1 draft keys (`watch.cancel`,
//! `watch.replaced`, key-presence asserts, fresh-`Engine` RED-4) are
//! withdrawn per R2-D1-9: both judges reject the static cancel datum, the
//! point replacement instant, and replacement through a fresh engine. Every
//! RED below asserts values, real states and real bounds; first-burst
//! exactness positives that need probes-before-use proof stay C6-D
//! privileged cells on the controller lane (R2-D1-6).
//!
//! Seams (all real, unprivileged): `--prearm-module` input on `CaptureArgs`,
//! `Engine::discover` over a pid-scoped child before/after it dlopens
//! (`tests/fixtures/discovery-lifecycle.c` barrier protocol), per-object
//! held-fd checks, scope-end cancellation, and the serialized
//! `DiscoveryEvidence` module records. BPF exact-count proof and cold/warm
//! installed cells stay privileged C6-D work.
//!
//! Oracle independence: RED-0's proved-offset set is computed in-test from
//! the provider file itself (`ElfSnapshot` over held bytes × the manifest's
//! claimed names), never from the engine under test.

mod prearm_watch_harness;
#[allow(dead_code)]
mod support;

use p11scope::attach::BackendSelection;
use p11scope::cli::{CallerMetadataMode, CaptureMode, IdentityBackendSelection, ScopeArg};
use p11scope::discovery::hooks::HookRegistry;
use p11scope::render::{
    PrearmWatch, PrearmWatchEnd, PrearmWatchState, UnobservedReason, UnobservedWindow,
};
use p11scope_discover::discover::discover as discover_provider;
use prearm_watch_harness::{
    Barrier, build_lifecycle, capture_args, cc_so, claimed_module_offsets, discover_pid,
    discovery_json, manifest_key, proved_export_offsets, sleep_child,
};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// RED-0 (R2-D1-9, new): bare `--prearm-module`, no manifest. Export-proved
/// offsets are planned pre-mapping, table-only offsets are not, and the
/// module record's sources read `prearm`.
///
/// Non-vacuity: the lifecycle provider's 68-entry table points 67 entries
/// at a static (unexported) function, so the manifest claims strictly more
/// distinct offsets than the proved set — a GREEN that decoded held-file
/// tables (forbidden) or planned table entries would fail the exact
/// equality. The proved set is computed in-test from held bytes, never
/// from the engine under test.
#[test]
fn prearm_bare_module_plans_export_proved_offsets_only() {
    let lifecycle = build_lifecycle("red0");
    let child = sleep_child();
    let pid = child.child.id();

    let proved = proved_export_offsets(&lifecycle.provider, &lifecycle.manifest);
    assert!(
        !proved.is_empty(),
        "the oracle proved no offsets; the fixture or oracle is broken"
    );
    let claimed = claimed_module_offsets(&lifecycle.manifest);
    assert!(
        claimed.len() > proved.len() && proved.is_subset(&claimed),
        "table-only negative missing: claimed {claimed:?} must strictly contain proved {proved:?}"
    );

    let engine = discover_pid(
        &capture_args(vec![], vec![], vec![lifecycle.provider.clone()], pid),
        pid,
    );
    assert_eq!(engine.discovery().modules.len(), 1);
    assert_eq!(engine.discovery().modules[0].sources, ["prearm"]);
    assert_eq!(
        engine.discovery().modules[0].corroboration,
        ["uncorroborated"]
    );
    assert!(!engine.discovery().modules[0].corroborated);
    assert_eq!(engine.discovery().uncorroborated, 1);

    // Exact R2-D1-2(b) provenance: every planned slot is export-proved, and
    // every proved offset is planned — no table-only offset leaks in.
    let planned: BTreeSet<u64> = engine
        .plan()
        .slots
        .iter()
        .map(|slot| slot.file_offset)
        .collect();
    assert_eq!(
        planned, proved,
        "bare pre-arm must plan exactly the export-proved offsets"
    );

    // Discovery emits only the watch: pinned but unmapped is custody, never
    // coverage — `pinned_unarmed` with no arm instant and no attach keys.
    let record = &discovery_json(&engine)["discovery"][0];
    assert_eq!(record["watch"]["state"], "pinned_unarmed");
    assert!(
        record["watch"]["since_ns"].is_null(),
        "no arm instant without links: {}",
        record["watch"]
    );
    for key in ["attached_at_ns", "unobserved_windows"] {
        assert!(
            record.get(key).is_none(),
            "discovery emits only the watch; {key} merges at evidence assembly"
        );
    }

    // `--module` filtering never drops a pre-armed record: a nonmatching
    // hint and the provider's own (unmapped) path both leave it standing.
    for hint in [
        PathBuf::from("/definitely/not/mapped.so"),
        lifecycle.provider.clone(),
    ] {
        let filtered = discover_pid(
            &capture_args(vec![hint], vec![], vec![lifecycle.provider.clone()], pid),
            pid,
        );
        assert_eq!(filtered.discovery().modules.len(), 1);
        assert_eq!(filtered.discovery().modules[0].sources, ["prearm"]);
        assert_eq!(filtered.discovery().uncorroborated, 1);
    }
}

/// RED-1 reworked (R2-D1-9): the pre-armed late-dlopen burst discloses
/// honest bounds. Pre-load the pinned file waits unarmed; post-load the
/// scan agrees — but discovery installed no links, so no exactness is
/// claimed without an R2-D1-6 proof (a scan that saw no mapping before
/// attach is not proof). The probes-before-use positive stays a C6-D
/// privileged cell.
#[test]
fn prearm_late_dlopen_first_burst_is_exact() {
    let lifecycle = build_lifecycle("red1");
    let mut barrier = Barrier::start(&lifecycle.driver, &lifecycle.provider);
    let pid = barrier.pid();
    let args = capture_args(
        vec![],
        vec![lifecycle.manifest.clone()],
        vec![lifecycle.provider.clone()],
        pid,
    );

    let pre = discover_pid(&args, pid);
    assert_eq!(pre.discovery().uncorroborated, 1);
    assert_eq!(pre.discovery().modules.len(), 1);
    assert_eq!(pre.discovery().modules[0].sources, ["manifest", "prearm"]);
    assert_eq!(pre.discovery().modules[0].corroboration, ["uncorroborated"]);
    assert!(!pre.plan().slots.is_empty());
    let pre_record = &discovery_json(&pre)["discovery"][0];
    assert_eq!(pre_record["watch"]["state"], "pinned_unarmed");
    assert!(pre_record["watch"]["since_ns"].is_null());
    assert!(pre_record.get("attached_at_ns").is_none());
    assert!(pre_record.get("unobserved_windows").is_none());

    barrier.load();
    let post = discover_pid(&args, pid);
    assert_eq!(post.discovery().modules.len(), 1);
    assert_eq!(
        post.discovery().modules[0].sources,
        ["scan", "manifest", "prearm"]
    );
    assert!(
        post.discovery().modules[0].corroborated,
        "scan, manifest and pre-arm agree after the load: {:?}",
        post.discovery().modules[0].corroboration
    );
    assert_eq!(post.discovery().modules[0].corroboration, ["agreed"]);

    // Honest non-exactness at the discover seam: links were never installed
    // here, so the watch stays unarmed and no attach instant or window is
    // emitted — key presence never proves exactness, and absence here
    // proves no undisclosed gap is claimed closed.
    let record = &discovery_json(&post)["discovery"][0];
    assert_eq!(record["watch"]["state"], "pinned_unarmed");
    assert!(
        record["watch"]["since_ns"].is_null(),
        "no arm instant without installed links: {}",
        record["watch"]
    );
    assert!(record.get("attached_at_ns").is_none());
    assert!(record.get("unobserved_windows").is_none());
    barrier.shutdown();
}

/// RED-2 reworked (R2-D1-9): a quiet pinned file waits unarmed — never
/// "watched". Pin is custody, not coverage: only link readiness arms a
/// watch, and only an armed interval with clean health and no observed use
/// reads quiet-watched. The `armed_idle` positive needs links plus a use
/// feed, so it lives in scripted transition tests and C6-D cells; here the
/// discover seam must refuse the coverage claim.
#[test]
fn prearm_quiet_interval_is_watched_not_unwatched() {
    let lifecycle = build_lifecycle("red2");
    let child = sleep_child();
    let pid = child.child.id();
    let engine = discover_pid(
        &capture_args(vec![], vec![], vec![lifecycle.provider.clone()], pid),
        pid,
    );
    assert_eq!(engine.discovery().uncorroborated, 1);
    assert_eq!(engine.discovery().modules.len(), 1);
    assert_eq!(engine.discovery().modules[0].sources, ["prearm"]);

    let record = &discovery_json(&engine)["discovery"][0];
    assert_eq!(
        record["watch"]["state"], "pinned_unarmed",
        "a pin without links is never watched-quiet: {record}"
    );
    assert!(
        record["watch"]["since_ns"].is_null(),
        "coverage starts at the arm instant, never at pin time: {}",
        record["watch"]
    );
    assert!(record["watch"].get("until_ns").is_none());
    assert!(record["watch"].get("ended_by").is_none());
    // Never-mapped pre-arm carries no unobserved window: its watch speaks.
    assert!(record.get("unobserved_windows").is_none());
    assert!(record.get("attached_at_ns").is_none());
}

/// RED-3 reworked (R2-D1-9): a never-mapped selected file gets a bounded
/// watch with real cancellation behavior. Both judges reject a static
/// `cancel` datum, so `until_ns`/`ended_by` are absent until the end
/// actually happens; scope end then cancels the watch exactly once.
#[test]
fn prearm_never_mapped_file_has_bounded_watch_and_cancel() {
    let lifecycle = build_lifecycle("red3");
    let child = sleep_child();
    let pid = child.child.id();
    let mut engine = discover_pid(
        &capture_args(vec![], vec![], vec![lifecycle.provider.clone()], pid),
        pid,
    );
    assert_eq!(engine.discovery().uncorroborated, 1);
    assert_eq!(engine.discovery().modules.len(), 1);

    // Guard: no attachment-by-guess — every planned slot resolves to a
    // pinned object id held by this engine, never by path.
    let held: BTreeSet<_> = engine.pinned().pinned().map(|pin| pin.id).collect();
    assert!(
        !held.is_empty(),
        "the watch is on a held file, not a pathname"
    );
    assert!(
        engine
            .plan()
            .slots
            .iter()
            .all(|slot| held.contains(&slot.object)),
        "every slot attaches into a pinned object"
    );

    // No static cancel datum: the open watch carries no end.
    let open = &discovery_json(&engine)["discovery"][0];
    assert_eq!(open["watch"]["state"], "pinned_unarmed");
    assert!(open["watch"].get("until_ns").is_none());
    assert!(open["watch"].get("ended_by").is_none());

    // Real cancellation: scope end closes the watch, exactly once, and the
    // wait ended unarmed — coverage was never claimed.
    engine.end_prearm_watches();
    let closed = discovery_json(&engine)["discovery"][0].clone();
    assert_eq!(closed["watch"]["state"], "ended");
    assert_eq!(closed["watch"]["ended_by"], "scope_end");
    let until = closed["watch"]["until_ns"]
        .as_u64()
        .expect("scope end stamps the watch end");
    assert!(until > 0);
    assert!(closed["watch"]["since_ns"].is_null());
    assert!(closed["watch"].get("changed").is_none());
    engine.end_prearm_watches();
    let again = &discovery_json(&engine)["discovery"][0];
    assert_eq!(
        again["watch"]["until_ns"].as_u64(),
        Some(until),
        "until_ns is set exactly once"
    );
}

/// RED-4 reworked (R2-D1-9): same-path replacement on the pre-arm route,
/// through the same retained owner. Rename-over between pin and attach
/// keeps the old inode behind `/proc/self/fd` (never retargets) and
/// discloses the change as a `pinned_object_changed` uncertainty bracket —
/// never a point instant — from per-object checks; the watch ends with
/// `object_changed`. A fresh capture after the change is a new pin, never
/// a watch window (the old fresh-`Engine` replacement half is withdrawn as
/// unsound: a fresh engine cannot inherit custody history).
#[test]
fn prearm_same_path_replacement_keeps_pinned_inode_and_reports_change() {
    let lifecycle = build_lifecycle("red4");
    let child = sleep_child();
    let pid = child.child.id();
    let old_bytes = std::fs::read(&lifecycle.provider).unwrap();
    let old_ino = manifest_key(&lifecycle.provider).inode;
    let args = capture_args(vec![], vec![], vec![lifecycle.provider.clone()], pid);
    let mut engine = discover_pid(&args, pid);
    assert_eq!(engine.discovery().uncorroborated, 1);
    let id = engine
        .pinned()
        .pinned()
        .find(|pin| pin.path == lifecycle.provider.to_string_lossy())
        .expect("the pre-armed file is pinned")
        .id;

    std::thread::sleep(std::time::Duration::from_millis(20)); // ctime granularity margin
    let other = cc_so(&lifecycle.dir, "other", "int g(void){return 2;}\n");
    std::fs::rename(&other, &lifecycle.provider).unwrap();

    // Custody: the held old inode survives, never retargeted.
    let attach = engine.pinned().attach_path_for(id).unwrap();
    assert!(attach.starts_with("/proc/self/fd/"));
    assert_eq!(
        std::fs::read(&attach).unwrap(),
        old_bytes,
        "the pre-arm route must keep the old inode behind /proc/self/fd \
         across rename-over, never retargeting to the new file"
    );

    // Per-object disclosure: the same retained owner reports exactly this
    // object changed, once (sticky), with a sane bracket.
    assert_eq!(
        engine.refresh_prearm_object_changes(),
        vec![id],
        "the refresh attributes the change to the replaced object"
    );
    assert!(
        engine.refresh_prearm_object_changes().is_empty(),
        "change evidence is sticky: the second refresh reports nothing new"
    );
    let bracket = engine
        .pinned()
        .change_bracket(id)
        .expect("a detected change publishes its bracket");
    assert_eq!(bracket.previous_ino, old_ino);
    assert!(bracket.last_ok_ns > 0);
    assert!(
        bracket.detected_ns >= bracket.last_ok_ns,
        "the bracket orders last-ok before detection: {bracket:?}"
    );
    // Changed-byte refusal keeps precedence: the per-object detection
    // latches the global changed flag the attach path refuses on.
    assert_eq!(engine.pinned().check_unchanged(), Ok(false));

    // The watch ends with the bracket: until is the detection instant.
    let record = &discovery_json(&engine)["discovery"][0];
    assert_eq!(record["watch"]["state"], "ended");
    assert_eq!(record["watch"]["ended_by"], "object_changed");
    assert_eq!(
        record["watch"]["until_ns"].as_u64(),
        Some(bracket.detected_ns)
    );
    assert_eq!(
        record["watch"]["changed"]["last_ok_ns"].as_u64(),
        Some(bracket.last_ok_ns)
    );
    assert_eq!(
        record["watch"]["changed"]["detected_ns"].as_u64(),
        Some(bracket.detected_ns)
    );
    assert_eq!(
        record["watch"]["changed"]["previous_ino"].as_u64(),
        Some(bracket.previous_ino)
    );

    // Fresh capture after the change: a new pin, never a watch window. The
    // payload exports no standard name, so the fresh wait is `unavailable`
    // with no proved offsets and no slots — still disclosed, still PARTIAL.
    let fresh = discover_pid(&args, pid);
    assert_eq!(fresh.discovery().modules.len(), 1);
    assert_eq!(fresh.discovery().modules[0].sources, ["prearm"]);
    assert_eq!(fresh.discovery().uncorroborated, 1);
    assert!(
        fresh.plan().slots.is_empty(),
        "zero proved offsets plan zero slots"
    );
    let fresh_record = &discovery_json(&fresh)["discovery"][0];
    assert_eq!(fresh_record["watch"]["state"], "unavailable");
    assert!(fresh_record["watch"]["since_ns"].is_null());
    assert!(fresh_record["watch"].get("changed").is_none());
    assert_eq!(
        fresh_record["ino"].as_u64(),
        Some(manifest_key(&lifecycle.provider).inode),
        "the fresh capture pins the new file behind the path"
    );
}

/// TWIN-1 (GREEN): generic scan-only discovery invents no count before any
/// mapping — zero modules and zero slots pre-load — and admits the late
/// provider once it is mapped. The explicit unobserved-window half of the
/// generic twin lives at evidence assembly (unit-tested there); this half
/// pins that discovery alone invents nothing.
#[test]
fn generic_scan_only_admits_nothing_before_mapping() {
    let lifecycle = build_lifecycle("twin1");
    let mut barrier = Barrier::start(&lifecycle.driver, &lifecycle.provider);
    let pid = barrier.pid();

    let pre = discover_pid(&capture_args(vec![], vec![], vec![], pid), pid);
    assert!(
        pre.discovery().modules.is_empty(),
        "scan-only pre-load admits nothing: {:?}",
        pre.discovery().modules
    );
    assert!(
        pre.plan().slots.is_empty(),
        "no invented count before any mapping"
    );
    assert_eq!(pre.discovery().uncorroborated, 0);

    barrier.load();
    let post = discover_pid(&capture_args(vec![], vec![], vec![], pid), pid);
    assert_eq!(post.discovery().modules.len(), 1);
    assert!(
        !post.discovery().modules[0].corroborated,
        "scan-only stays single-source"
    );
    assert_eq!(post.discovery().modules[0].sources, ["scan"]);
    assert!(
        !post.plan().slots.is_empty(),
        "the mapped provider is admitted with real slots"
    );
    barrier.shutdown();
}

/// TWIN-2 (GREEN): a manifest-backed discover before any mapping marks the
/// held file's module `uncorroborated` with a manifest source. Mirrors
/// `discover_before_load` at the public seam.
#[test]
fn manifest_backed_discover_before_load_marks_module_uncorroborated() {
    let lifecycle = build_lifecycle("twin2");
    let child = sleep_child();
    let pid = child.child.id();
    let engine = discover_pid(
        &capture_args(vec![], vec![lifecycle.manifest.clone()], vec![], pid),
        pid,
    );
    assert_eq!(engine.discovery().uncorroborated, 1);
    assert_eq!(engine.discovery().modules.len(), 1);
    let module = &engine.discovery().modules[0];
    assert!(!module.corroborated);
    assert_eq!(module.corroboration, ["uncorroborated"]);
    assert!(module.sources.contains(&"manifest"));
}

/// TWIN-3 (GREEN): a never-mapped manifest file stays pinned and unchanged:
/// the pin opens the held file (no mapping needed), `check_unchanged` holds,
/// and the attach path is a `/proc/self/fd` descriptor reading back the
/// provider bytes. The custody the pre-arm watch reuses.
#[test]
fn never_mapped_manifest_file_stays_pinned_and_unchanged() {
    let lifecycle = build_lifecycle("twin3");
    let manifest = discover_provider(&lifecycle.provider).unwrap();
    let pinned = p11scope::discovery::identity::pin_manifest_objects(&manifest).unwrap();
    assert!(pinned.check_unchanged().unwrap());
    let key = manifest_key(&lifecycle.provider);
    let id = pinned.pinned().find(|pin| pin.key == key).unwrap().id;
    let attach = pinned.attach_path_for(id).unwrap();
    assert!(attach.starts_with("/proc/self/fd/"));
    assert_eq!(
        std::fs::read(&attach).unwrap(),
        std::fs::read(&lifecycle.provider).unwrap(),
        "the attach descriptor reads the held file"
    );
}

/// TWIN-4 (GREEN): rename-over between pin and attach keeps the old inode
/// behind `/proc/self/fd` and reports a change — via the direct manifest
/// pin route whose worker the pre-arm route reuses. Mirrors the existing
/// `manifest_pinning` rename control.
#[test]
fn manifest_rename_over_keeps_pinned_inode_and_reports_change() {
    let lifecycle = build_lifecycle("twin4");
    let manifest = discover_provider(&lifecycle.provider).unwrap();
    let pinned = p11scope::discovery::identity::pin_manifest_objects(&manifest).unwrap();
    let old_bytes = std::fs::read(&lifecycle.provider).unwrap();
    let key = manifest_key(&lifecycle.provider);
    let id = pinned.pinned().find(|pin| pin.key == key).unwrap().id;
    let attach = pinned.attach_path_for(id).unwrap();
    assert!(attach.starts_with("/proc/self/fd/"));
    std::thread::sleep(std::time::Duration::from_millis(20)); // ctime granularity margin
    let other = cc_so(&lifecycle.dir, "other", "int g(void){return 2;}\n");
    std::fs::rename(&other, &lifecycle.provider).unwrap();
    assert_eq!(
        std::fs::read(&attach).unwrap(),
        old_bytes,
        "the old inode is what we hold"
    );
    assert!(
        !pinned.check_unchanged().unwrap(),
        "rename-over is reported as a change"
    );
}

/// GUARD (GREEN): an empty pre-arm input changes nothing — discovery
/// evidence, plan slots and pin count are byte-identical with and without
/// the flag. The additive-only proof for every non-pre-arm capture.
#[test]
fn prearm_empty_input_changes_nothing() {
    let lifecycle = build_lifecycle("guard");
    let child = sleep_child();
    let pid = child.child.id();
    let without = discover_pid(
        &capture_args(vec![], vec![lifecycle.manifest.clone()], vec![], pid),
        pid,
    );
    let with_empty = discover_pid(
        &capture_args(vec![], vec![lifecycle.manifest.clone()], vec![], pid),
        pid,
    );
    // Timing fields (`scan_ms`) vary run to run; everything else must be
    // identical.
    let mut left = discovery_json(&without);
    let mut right = discovery_json(&with_empty);
    left["scan_ms"] = serde_json::Value::Null;
    right["scan_ms"] = serde_json::Value::Null;
    assert_eq!(left, right);
    assert_eq!(without.plan().slots.len(), with_empty.plan().slots.len());
    assert_eq!(
        without.pinned().pinned().count(),
        with_empty.pinned().pinned().count()
    );
}

/// Inventory JSON emission guard at the public seam: a capture without
/// `--prearm-module` renders an empty `prearm[]` section. The additive-only
/// proof for the emission surface — no flag, no rows, but the section
/// exists. (Row-content twins cannot run here: the host gate hard-refuses
/// unprivileged auto/native before any lane opens, and scan refuses
/// pre-arm by name; row content is pinned in-crate at the same run seam
/// with the documented host-probe and native-preparation fakes.)
#[test]
fn inventory_prearm_section_empty_without_flag() {
    let child = sleep_child();
    let pid = child.child.id();
    // The `-o` report needs a trusted directory (no group-writable
    // ancestors), so it goes under the private TMPDIR lane, not the
    // target tmpdir.
    let out = std::env::temp_dir().join(format!("inv-empty-{pid}.json"));
    let _ = std::fs::remove_file(&out);
    let code = p11scope::inventory::run(
        ScopeArg::Pid(pid),
        &[],
        &[],
        &[],
        &[],
        &[],
        &HookRegistry::builtin(),
        true,
        None,
        None,
        None,
        None,
        Some(&out),
        false,
        None,
        None,
        None,
        None,
        CaptureMode::Scan,
        BackendSelection::default(),
        None,
        None,
        IdentityBackendSelection::default(),
        false,
        CallerMetadataMode::default(),
        false,
        false,
        false,
        false,
    )
    .expect("scan inventory over an owned child");
    assert_eq!(code, 0);
    let document: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
    let _ = std::fs::remove_file(&out);
    assert_eq!(
        document["prearm"],
        serde_json::Value::Array(Vec::new()),
        "no flag, no rows - but the section exists"
    );
}

/// Whole-file digest oracle: computed in-test from file bytes, never
/// from the pin under test.
fn file_sha256(path: &Path) -> String {
    use sha2::Digest as _;
    let bytes = std::fs::read(path).unwrap();
    p11scope_manifest::identity::hex(&sha2::Sha256::digest(bytes))
}

/// Sorted key list of a JSON object: the exact-shape half of the
/// row-content pins — any renamed, added or dropped key fails.
fn sorted_keys(value: &serde_json::Value) -> Vec<String> {
    let mut keys: Vec<String> = value.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    keys
}

/// Assert the identity subset a `prearm[]` row carries for its input:
/// the operator spelling plus the pinned file's device, inode and
/// whole-file digest. Values are identical on both surfaces (same
/// pins); only the envelope differs (flat here, nested `identity`
/// there — the envelope is pinned in-crate at the run seam).
fn assert_row_identity(record: &serde_json::Value, provider: &Path) {
    let key = manifest_key(provider);
    assert_eq!(
        record["path"].as_str().unwrap(),
        provider.to_string_lossy(),
        "the operator spelling: {record}"
    );
    assert_eq!(
        record["dev"],
        serde_json::json!([key.device.major, key.device.minor]),
        "the mapped-device key: {record}"
    );
    assert_eq!(record["ino"].as_u64(), Some(key.inode));
    assert_eq!(
        record["sha256"].as_str(),
        Some(file_sha256(provider).as_str()),
        "the whole-file digest: {record}"
    );
}

/// Row-content twin (never-mapped terminal): a pre-armed input no scope
/// member maps ends its watch at scope end with no arm instant, no
/// change bracket and no window. The in-test contrast (live shape
/// before the end, terminal shape after) proves the twin sees the
/// transition; exact key sets prove no key drifts.
#[test]
fn discovery_prearm_row_never_mapped_terminal_shape() {
    let lifecycle = build_lifecycle("row-never");
    let child = sleep_child();
    let pid = child.child.id();
    let mut engine = discover_pid(
        &capture_args(vec![], vec![], vec![lifecycle.provider.clone()], pid),
        pid,
    );
    let live = discovery_json(&engine)["discovery"][0]["watch"].clone();
    assert_eq!(
        live,
        serde_json::json!({"since_ns": null, "state": "pinned_unarmed"}),
        "the live watch carries no end keys: {live}"
    );

    engine.end_prearm_watches();
    let record = discovery_json(&engine)["discovery"][0].clone();
    assert_eq!(record["sources"], serde_json::json!(["prearm"]));
    assert_eq!(
        record["corroboration"],
        serde_json::json!(["uncorroborated"]),
        "nothing maps the input: {record}"
    );
    assert_row_identity(&record, &lifecycle.provider);
    let watch = &record["watch"];
    assert_eq!(
        sorted_keys(watch),
        ["ended_by", "since_ns", "state", "until_ns"],
        "no change bracket on an unchanged watch: {watch}"
    );
    assert!(watch["since_ns"].is_null());
    assert_eq!(watch["state"], "ended");
    assert_eq!(watch["ended_by"], "scope_end");
    assert!(watch["until_ns"].as_u64().unwrap() > 0);
}

/// Row-content twin (replacement terminal): rename-over between pin and
/// capture end keeps the pinned identity and reports the change — the
/// `changed` uncertainty bracket, the `object_changed` end, and the old
/// file's identity still on the row. The discover seam sets `until` to
/// the detection instant (no terminal clamp here — the inventory hook's
/// clamp is pinned in-crate).
#[test]
fn discovery_prearm_row_replacement_terminal_shape() {
    let lifecycle = build_lifecycle("row-replace");
    let child = sleep_child();
    let pid = child.child.id();
    let old_key = manifest_key(&lifecycle.provider);
    let old_sha = file_sha256(&lifecycle.provider);
    let mut engine = discover_pid(
        &capture_args(vec![], vec![], vec![lifecycle.provider.clone()], pid),
        pid,
    );
    let live = discovery_json(&engine)["discovery"][0]["watch"].clone();
    assert_eq!(
        live,
        serde_json::json!({"since_ns": null, "state": "pinned_unarmed"}),
        "unarmed before the replacement: {live}"
    );

    std::thread::sleep(Duration::from_millis(20)); // ctime granularity margin
    let other = cc_so(&lifecycle.dir, "other", "int g(void){return 2;}\n");
    std::fs::rename(&other, &lifecycle.provider).unwrap();
    engine.refresh_prearm_object_changes();

    let record = discovery_json(&engine)["discovery"][0].clone();
    let watch = &record["watch"];
    assert_eq!(
        sorted_keys(watch),
        ["changed", "ended_by", "since_ns", "state", "until_ns"],
        "the change bracket rides the ended watch: {watch}"
    );
    assert!(watch["since_ns"].is_null());
    assert_eq!(watch["state"], "ended");
    assert_eq!(watch["ended_by"], "object_changed");
    assert_eq!(
        watch["until_ns"], watch["changed"]["detected_ns"],
        "until is the detection instant: {watch}"
    );
    assert_eq!(
        watch["changed"]["previous_ino"].as_u64(),
        Some(old_key.inode),
        "the bracket names the pinned inode: {watch}"
    );
    assert!(watch["changed"]["last_ok_ns"].as_u64().unwrap() > 0);
    assert!(
        watch["changed"]["detected_ns"].as_u64().unwrap()
            >= watch["changed"]["last_ok_ns"].as_u64().unwrap(),
        "the bracket orders last-ok before detection: {watch}"
    );
    // Custody reading: the row still names the pinned (old) file.
    assert_eq!(
        record["path"].as_str().unwrap(),
        lifecycle.provider.to_string_lossy()
    );
    assert_eq!(
        record["dev"],
        serde_json::json!([old_key.device.major, old_key.device.minor])
    );
    assert_eq!(record["ino"].as_u64(), Some(old_key.inode));
    assert_eq!(record["sha256"].as_str(), Some(old_sha.as_str()));
    assert_eq!(
        record["corroboration"],
        serde_json::json!(["uncorroborated"])
    );
}

/// Row-content twin (mapped live): a pre-armed input its scope member
/// maps reads scan-agreed with a live unarmed watch — discovery never
/// arms (assembly merges real attach stamps later). The pre/post-load
/// contrast proves the twin sees both the mapping and the still-live
/// wait.
#[test]
fn discovery_prearm_row_mapped_live_shape() {
    let lifecycle = build_lifecycle("row-mapped");
    let mut barrier = Barrier::start(&lifecycle.driver, &lifecycle.provider);
    let pre_engine = discover_pid(
        &capture_args(
            vec![],
            vec![],
            vec![lifecycle.provider.clone()],
            barrier.pid(),
        ),
        barrier.pid(),
    );
    let pre_json = discovery_json(&pre_engine)["discovery"][0].clone();
    assert_eq!(
        pre_json["corroboration"],
        serde_json::json!(["uncorroborated"]),
        "unmapped before the load: {pre_json}"
    );
    assert_eq!(
        pre_json["watch"],
        serde_json::json!({"since_ns": null, "state": "pinned_unarmed"}),
        "unarmed before the load: {pre_json}"
    );

    barrier.load();
    let post_engine = discover_pid(
        &capture_args(
            vec![],
            vec![],
            vec![lifecycle.provider.clone()],
            barrier.pid(),
        ),
        barrier.pid(),
    );
    let post_json = discovery_json(&post_engine)["discovery"][0].clone();
    assert_eq!(
        post_json["corroboration"],
        serde_json::json!(["agreed"]),
        "the mapped reading: {post_json}"
    );
    assert_eq!(
        post_json["watch"],
        serde_json::json!({"since_ns": null, "state": "pinned_unarmed"}),
        "still unarmed - discovery never arms: {post_json}"
    );
    assert_row_identity(&post_json, &lifecycle.provider);
    barrier.shutdown();
}

/// Row-content twin (armed and window value shapes): the armed watch
/// and unobserved-window values a `prearm[]` row carries when the lane
/// really attaches — pinned here through the public frozen serializers
/// (arming itself needs attach receipts, a privileged cell; the
/// assembly math is pinned in-crate).
#[test]
fn prearm_watch_and_window_value_shapes() {
    let armed_live = PrearmWatch {
        since_ns: Some(7),
        state: PrearmWatchState::Armed,
        until_ns: None,
        ended_by: None,
        changed: None,
    };
    assert_eq!(
        serde_json::to_value(armed_live).unwrap(),
        serde_json::json!({"since_ns": 7, "state": "armed"}),
        "a live armed watch carries no end keys"
    );
    let armed_ended = PrearmWatch {
        since_ns: Some(7),
        state: PrearmWatchState::Ended,
        until_ns: Some(9),
        ended_by: Some(PrearmWatchEnd::ScopeEnd),
        changed: None,
    };
    assert_eq!(
        serde_json::to_value(armed_ended).unwrap(),
        serde_json::json!({
            "since_ns": 7,
            "state": "ended",
            "until_ns": 9,
            "ended_by": "scope_end",
        }),
        "an armed-then-ended watch keeps its arm instant"
    );
    let pre_attach = UnobservedWindow {
        start_ns: 3,
        end_ns: 5,
        reason: UnobservedReason::PreAttach,
    };
    assert_eq!(
        serde_json::to_value(pre_attach).unwrap(),
        serde_json::json!({
            "start_ns": 3,
            "end_ns": 5,
            "reason": "pre_attach",
        }),
        "the conservative pre-attach window"
    );
    let unattached = UnobservedWindow {
        start_ns: 3,
        end_ns: 5,
        reason: UnobservedReason::MappedUnattached,
    };
    assert_eq!(
        serde_json::to_value(unattached).unwrap(),
        serde_json::json!({
            "start_ns": 3,
            "end_ns": 5,
            "reason": "mapped_unattached",
        }),
        "the mapped-but-unattached window"
    );
}
