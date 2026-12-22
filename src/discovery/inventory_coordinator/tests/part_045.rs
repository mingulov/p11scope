
/// Slice 1: past the run-wide image bound the concise count stays
/// a disclosed lower bound.
#[test]
fn unidentified_images_saturate_run_wide_with_a_lower_bound() {
    let (mut native, _) = NativeScene::new();
    let rows: Vec<_> = (0..16385u64)
        .map(|ticket| native.row(1000 + ticket, 1, 9, 210, 0))
        .collect();
    native.witness(rows);
    // Bounded re-sight visits drain over continuations: read on
    // until every row was attempted and decided.
    for _ in 0..24 {
        if native.scene.coordinator.binder.census().pending == 0 {
            break;
        }
        native.witness(Vec::new());
    }
    assert_eq!(native.scene.coordinator.binder.census().pending, 0);
    let (text, document) = slice_one_views(&native);
    assert_eq!(
        document["observation"]["native_witnesses"]["unbound_images"],
        16384
    );
    assert_eq!(
        document["observation"]["native_witnesses"]["unbound_images_saturated"],
        true
    );
    assert_eq!(
        document["modules"][0]["unbound_use"]["pids_dropped"],
        16385 - 4096
    );
    assert!(
        text.contains("from 16384 caller processes not fully identified (exited or never scanned); host pids 9, 9, 9, 9, 9 (+16380 more; not running now or never scanned); image bound reached, more callers possible"),
        "saturation is disclosed:\n{text}"
    );
}

/// Slice 1: a batch whose caller control shows identity refusals
/// discloses IdentityUnavailable next to the caller count.
#[test]
fn ticket_budget_strain_discloses_identity_unavailable() {
    let (mut native, _) = NativeScene::new();
    let row = native.row(41, 1, 9, 210, 0);
    native.witness(vec![row]);
    let NativeBatch::Witness(mut batch) = native.stamps.read(native.domain, Vec::new()) else {
        unreachable!("the scripted read constructs a witness batch");
    };
    batch.health.caller_control = Some(p11scope_ebpf_common::ImageIdentityControl {
        limit: 16_384,
        next_ticket: 16_384,
        unavailable: 3,
        create_failures: 0,
        retry_exhausted: 0,
    });
    native.stage(NativeBatch::Witness(batch));
    native.scene.coordinator.commit_batch(false).unwrap();
    let (text, document) = slice_one_views(&native);
    assert_eq!(
        document["observation"]["native_witnesses"]["identity_unavailable"],
        3
    );
    assert_eq!(
        document["observation"]["native_witnesses"]["identity_budget_exhausted"],
        true
    );
    assert!(
        text.contains(
            "identity unavailable: no caller identity for 3 process images (ticket budget spent)"
        ),
        "the strain is disclosed:\n{text}"
    );
    assert!(
        text.contains("unidentified callers: at least 1 call"),
        "the caller still counts:\n{text}"
    );
}

/// Slice 1: the caller count and its lower bound count only
/// module-level unidentified use — a bound edge's entries never
/// sum into them.
#[test]
fn bound_edge_entries_never_sum_into_unidentified_calls() {
    let (mut native, _) = NativeScene::new();
    native.answer(7, 500, 41);
    let mut bound = native.row(41, 1, 7, 100, 0);
    bound.entry_count = 9;
    let unbound = native.row(42, 1, 9, 210, 0);
    native.witness(vec![bound, unbound]);
    let (text, document) = slice_one_views(&native);
    assert_eq!(document["edges"][0]["entries"]["count"], 9);
    assert_eq!(document["modules"][0]["unbound_use"]["entries"], 1);
    let line = "unidentified callers: at least 1 call from 1 caller process not fully identified (exited or never scanned); host pids 9 (not running now or never scanned)";
    assert!(
        text.lines().any(|candidate| candidate == line),
        "only unidentified use counts:\n{text}"
    );
}

/// Part C: the concise caller line lists the historical host pid.
#[test]
fn concise_unidentified_callers_list_the_host_pid() {
    let (mut native, _) = NativeScene::new();
    let row = native.row(41, 1, 9, 210, 0);
    native.witness(vec![row]);
    let (text, _) = slice_one_views(&native);
    let line = "unidentified callers: at least 1 call from 1 caller process not fully identified (exited or never scanned); host pids 9 (not running now or never scanned)";
    assert!(
        text.lines().any(|candidate| candidate == line),
        "concise lists the host pid:\n{text}"
    );
}

/// Part C: verbose module detail lists every collected host pid
/// with its first-call time.
#[test]
fn verbose_unidentified_use_lists_every_host_pid_with_first_call_time() {
    let (mut native, _) = NativeScene::new();
    let first = native.row(41, 1, 9, 210, 0);
    let second = native.row(42, 1, 11, 1_200, 0);
    native.witness(vec![first, second]);
    let presentation = crate::inventory_present::Presentation::capture(
        &native.scene.coordinator,
        "native",
        0,
        2_000,
        1,
    );
    let text = crate::inventory_present::render_snapshot_with_verbosity(
        &presentation,
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(
        text.contains(
            "host pids: 9 (first call 1.8us ago), 11 (first call 800ns ago) (not running now or never scanned)"
        ),
        "verbose lists every pid with its first call:\n{text}"
    );
}

/// Part C: JSON carries the complete per-module pid list with
/// first-call stamps, plus the saturation count.
#[test]
fn json_unbound_use_carries_the_complete_pid_list() {
    let (mut native, _) = NativeScene::new();
    let first = native.row(41, 1, 9, 210, 0);
    let second = native.row(42, 1, 11, 220, 0);
    native.witness(vec![first, second]);
    let (_, document) = slice_one_views(&native);
    assert_eq!(
        document["modules"][0]["unbound_use"]["pids"],
        serde_json::json!([
            {"pid_host": 9, "first_call_ns": 210},
            {"pid_host": 11, "first_call_ns": 220},
        ])
    );
    assert_eq!(document["modules"][0]["unbound_use"]["pids_dropped"], 0);
}

/// Part C: a historical pid is never described as the live
/// process now holding it — the list carries no identity.
#[test]
fn a_reused_pid_is_listed_without_describing_the_live_process() {
    let (mut native, _) = NativeScene::new();
    let row = native.row(41, 1, 9, 210, 0);
    native.witness(vec![row]);
    // A different process now holds pid 9, admitted and live.
    native.scene.source.spawn(9, 900);
    native
        .scene
        .coordinator
        .adapter
        .admit(9, ImageAuthority::ScanPinned, 1_000)
        .unwrap();
    native.scene.project(9, 1_100);
    native.scene.coordinator.commit_batch(false).unwrap();
    let census = native.scene.coordinator.registry.witness_census().clone();
    assert_eq!((census.rows, census.bound, census.pending), (1, 0, 0));
    let (text, document) = slice_one_views(&native);
    let line = "unidentified callers: at least 1 call from 1 caller process not fully identified (exited or never scanned); host pids 9 (not running now or never scanned)";
    assert!(
        text.lines().any(|candidate| candidate == line),
        "the pid stays bare:\n{text}"
    );
    let pid = &document["modules"][0]["unbound_use"]["pids"][0];
    assert_eq!(
        pid,
        &serde_json::json!({"pid_host": 9, "first_call_ns": 210}),
        "exactly the number and its stamp, never an identity"
    );
}

/// Part C: two images of one historical tgid list twice — the pid
/// list is one entry per image, never deduplicated.
#[test]
fn one_tgid_two_cookies_lists_the_pid_twice() {
    let (mut native, _) = NativeScene::new();
    let first = native.row(41, 1, 9, 210, 0);
    let second = native.row(42, 1, 9, 220, 0);
    native.witness(vec![first, second]);
    let (text, document) = slice_one_views(&native);
    assert_eq!(
        document["modules"][0]["unbound_use"]["pids"],
        serde_json::json!([
            {"pid_host": 9, "first_call_ns": 210},
            {"pid_host": 9, "first_call_ns": 220},
        ])
    );
    let line = "unidentified callers: at least 2 calls from 2 caller processes not fully identified (exited or never scanned); host pids 9, 9 (not running now or never scanned)";
    assert!(
        text.lines().any(|candidate| candidate == line),
        "one entry per image:\n{text}"
    );
}

#[test]
fn a_row_read_before_its_callers_admission_downgrades_the_later_watch() {
    // Read before the admission: pid 9 holds no caller yet.
    let (mut native, _) = watched_native();
    let row = native.row(77, 1, 9, 1_000, 1);
    native.witness(vec![row]);
    native.scene.source.spawn(9, 900);
    let later = native
        .scene
        .coordinator
        .adapter
        .admit(9, ImageAuthority::ScanPinned, 1_500)
        .unwrap();
    native.scene.project(9, 1_600);
    native.scene.coordinator.commit_batch(false).unwrap();
    assert!(
        use_before_admission(&native.scene.coverage(later)),
        "{:?}",
        native.scene.coverage(later)
    );
}

#[test]
fn a_full_preadmission_stash_degrades_the_scope_with_a_gap() {
    let (mut native, caller) = watched_native();
    native
        .scene
        .coordinator
        .coverage.capture
        .as_mut()
        .unwrap()
        .preadmission
        .limit = 1;
    // Live writers: pruning cannot make room (R-C51-5).
    native.scene.source.spawn(9, 90);
    native.scene.source.spawn(11, 110);
    let rows = vec![
        native.row(77, 1, 9, 1_000, 0),
        native.row(78, 1, 11, 1_000, 0),
    ];
    native.witness(rows);
    assert_eq!(
        native.preadmission(),
        PreadmissionCounters {
            held: 1,
            limit: 1,
            pruned: 0,
            refused: 1,
        }
    );
    assert!(
        native
            .gap_subjects()
            .contains(&"native pre-admission rows past their bound".to_string()),
        "{:?}",
        native.gap_subjects()
    );
    // pid 7 had no unbound row, yet its watch degrades with the scope.
    assert!(
        use_before_admission(&native.scene.coverage(caller)),
        "{:?}",
        native.scene.coverage(caller)
    );
    native.scene.project(7, 2_000);
    native.scene.coordinator.commit_batch(false).unwrap();
    assert!(use_before_admission(&native.scene.coverage(caller)));
    // A caller admitted after the overflow, with no row of its own.
    native.scene.source.spawn(13, 1_300);
    let later = native
        .scene
        .coordinator
        .adapter
        .admit(13, ImageAuthority::ScanPinned, 2_100)
        .unwrap();
    native.scene.project(13, 2_200);
    native.scene.coordinator.commit_batch(false).unwrap();
    assert!(
        use_before_admission(&native.scene.coverage(later)),
        "{:?}",
        native.scene.coverage(later)
    );
}

fn stash_limit(native: &mut NativeScene, limit: usize) {
    native
        .scene
        .coordinator
        .coverage.capture
        .as_mut()
        .unwrap()
        .preadmission
        .limit = limit;
}

#[test]
fn an_exited_writer_is_pruned_before_the_stash_overflows() {
    let (mut native, caller) = watched_native();
    stash_limit(&mut native, 1);
    native.scene.source.spawn(9, 90);
    native.scene.source.spawn(11, 110);
    let row = native.row(77, 1, 9, 1_000, 0);
    native.witness(vec![row]);
    // pid 9 exits unadmitted: its entry can never apply again.
    native.scene.source.kill(9);
    let row = native.row(78, 1, 11, 1_010, 0);
    native.witness(vec![row]);
    assert!(
        !native
            .gap_subjects()
            .contains(&"native pre-admission rows past their bound".to_string()),
        "{:?}",
        native.gap_subjects()
    );
    assert_eq!(
        native.preadmission(),
        PreadmissionCounters {
            held: 1,
            limit: 1,
            pruned: 1,
            refused: 0,
        }
    );
    let document = crate::inventory::render_json(&native.scene.coordinator, "system", 0, 1_020, 1);
    assert_eq!(
        document["budgets"]["native_preadmission"],
        serde_json::json!({"limit": 1, "occupied": 1, "refused": 0, "pruned": 1})
    );
    assert!(!use_before_admission(&native.scene.coverage(caller)));
    // pid 11's entry stays and still downgrades its later admission.
    let later = native
        .scene
        .coordinator
        .adapter
        .admit(11, ImageAuthority::ScanPinned, 1_500)
        .unwrap();
    native.scene.project(11, 1_600);
    native.scene.coordinator.commit_batch(false).unwrap();
    assert!(use_before_admission(&native.scene.coverage(later)));
}

#[test]
fn a_reused_pid_drops_the_earlier_holders_entry() {
    let (mut native, _) = watched_native();
    stash_limit(&mut native, 1);
    native.scene.source.spawn(9, 90);
    let row = native.row(77, 1, 9, 1_000, 0);
    native.witness(vec![row]);
    // pid 9 now names another process, admitted with no row of its own.
    native.scene.source.kill(9);
    native.scene.source.spawn(9, 950);
    let reused = native
        .scene
        .coordinator
        .adapter
        .admit(9, ImageAuthority::ScanPinned, 1_500)
        .unwrap();
    native.scene.project(9, 1_600);
    native.scene.coordinator.commit_batch(false).unwrap();
    assert!(
        !use_before_admission(&native.scene.coverage(reused)),
        "{:?}",
        native.scene.coverage(reused)
    );
    // A full stash prunes the stale entry instead of overflowing.
    native.scene.source.spawn(11, 110);
    let row = native.row(78, 1, 11, 1_700, 0);
    native.witness(vec![row]);
    assert_eq!(
        native.preadmission(),
        PreadmissionCounters {
            held: 1,
            limit: 1,
            pruned: 1,
            refused: 0,
        }
    );
    assert!(!use_before_admission(&native.scene.coverage(reused)));
}

#[test]
fn an_entry_with_an_unreadable_start_is_held_while_its_pid_lives() {
    // Fail safe: with no start time to compare, only exit releases it.
    let (mut native, _) = watched_native();
    stash_limit(&mut native, 1);
    native.scene.source.spawn(9, 90);
    native.scene.source.blind(9);
    native.scene.source.spawn(11, 110);
    let row = native.row(77, 1, 9, 1_000, 0);
    native.witness(vec![row]);
    let row = native.row(78, 1, 11, 1_010, 0);
    native.witness(vec![row]);
    assert!(
        native
            .gap_subjects()
            .contains(&"native pre-admission rows past their bound".to_string())
    );
    assert_eq!(native.preadmission().pruned, 0);
}

/// A row whose endpoint resolves to no module still names its pid:
/// every module of that pid's callers downgrades (the `None` entry).
#[test]
fn an_unresolved_row_downgrades_every_module_of_its_pid() {
    let (mut native, caller) = watched_native();
    let mut row = native.row(77, 1, 7, 1_000, 0);
    row.endpoint = EndpointId(9_999);
    native.witness(vec![row]);
    assert!(
        use_before_admission(&native.scene.coverage(caller)),
        "{:?}",
        native.scene.coverage(caller)
    );
}

#[test]
fn an_unresolved_row_downgrades_a_later_admission_of_its_pid() {
    let (mut native, _) = watched_native();
    native.scene.source.spawn(9, 900);
    let mut row = native.row(77, 1, 9, 1_000, 0);
    row.endpoint = EndpointId(9_999);
    native.witness(vec![row]);
    let later = native
        .scene
        .coordinator
        .adapter
        .admit(9, ImageAuthority::ScanPinned, 1_500)
        .unwrap();
    native.scene.project(9, 1_600);
    native.scene.coordinator.commit_batch(false).unwrap();
    assert!(
        use_before_admission(&native.scene.coverage(later)),
        "{:?}",
        native.scene.coverage(later)
    );
}

/// The overflow reaches retained retired callers too: a frozen
/// `watched_no_use` is no more a fact than a live one.
#[test]
fn an_overflow_downgrades_a_retired_callers_frozen_watch() {
    let (mut native, caller) = watched_native();
    native.read(Vec::new());
    native.scene.source.kill(7);
    let events = native.scene.coordinator.adapter.reconcile(
        &BTreeSet::new(),
        &mut |_| ImageAuthority::ScanPinned,
        1_050,
    );
    assert_eq!(events.len(), 1, "{events:?}");
    native
        .scene
        .coordinator
        .registry
        .retire_caller(caller, "exited".into(), 1_050);
    native.scene.coordinator.commit_batch(false).unwrap();
    assert!(
        native
            .scene
            .coordinator
            .adapter
            .record(caller)
            .unwrap()
            .retired,
        "the record is retained, retired"
    );
    assert!(
        watched(&native.scene.coverage(caller)),
        "{:?}",
        native.scene.coverage(caller)
    );
    stash_limit(&mut native, 1);
    native.scene.source.spawn(9, 90);
    native.scene.source.spawn(11, 110);
    let rows = vec![
        native.row(77, 1, 9, 1_100, 0),
        native.row(78, 1, 11, 1_100, 0),
    ];
    native.witness(rows);
    assert!(
        use_before_admission(&native.scene.coverage(caller)),
        "{:?}",
        native.scene.coverage(caller)
    );
}

#[test]
fn a_bound_row_of_the_same_pid_keeps_the_caller_counted() {
    // Positives stay positives: the rule only replaces a watch.
    // C7 C4: the scripted row carries a count, so the positive is
    // `counted`.
    let (mut native, caller) = watched_native();
    native.answer(7, 500, 41);
    let row = native.row(41, 1, 7, 200, 0);
    native.witness(vec![row]);
    assert_eq!(
        native.scene.coverage(caller),
        UseCoverage::Counted {
            since_ns: 200,
            lossy: false,
            pid_exit: false
        }
    );
    assert!(
        native
            .scene
            .coordinator
            .coverage.capture
            .as_ref()
            .unwrap()
            .preadmission
            .entries
            .is_empty()
    );
}

#[test]
fn a_row_decided_after_stop_with_an_exec_in_its_window_still_downgrades_a_frozen_watch() {
    let (mut native, caller) = watched_native();
    // An exec at 45 sits strictly inside the row's late window (t0 40,
    // admission 50), so the post-stop decision keeps BeforeAdmission.
    // The hook predates the admission, so no successor is minted.
    native.scene.coordinator.leader_exit.exit_clocks_comparable = true;
    let at = native.stamps.tick();
    let drain = exec_hook_drain(native.domain, at, 45);
    let receipt = native.stage(NativeBatch::Lifecycle(drain));
    assert!(receipt.events.is_empty(), "{:?}", receipt.events);
    // A clean read at 1_010, then the stop freezes the watch there.
    native.read(Vec::new());
    native.scene.coordinator.end_capture_coverage(1_100);
    native.scene.coordinator.commit_batch(false).unwrap();
    assert!(watched(&native.scene.coverage(caller)));
    native.answer(7, 500, 41);
    let row = native.row(41, 1, 7, 40, 0);
    native.witness(vec![row]);
    assert!(
        use_before_admission(&native.scene.coverage(caller)),
        "{:?}",
        native.scene.coverage(caller)
    );
}

/// R-C51-3: a row lifecycle loss left unbound downgrades the same way,
/// sticky, but the edge reads unknown `loss` — never watched, and not
/// `use_before_admission`.
#[test]
fn a_row_lifecycle_loss_left_unbound_reads_loss() {
    let (mut native, caller) = watched_native();
    native.answer(7, 500, 41);
    let row = native.row(41, 1, 7, 200, 0);
    let mut batch = native.stamps.read(native.domain, vec![row]);
    let NativeBatch::Witness(read) = &mut batch else {
        unreachable!()
    };
    // The ring lost a record before this read: the binder dates a loss.
    read.health.discovery_counters = Some([1, 0, 0, 0, 0]);
    native.stage(batch);
    native.drain();
    native.read(Vec::new());
    native.scene.coordinator.commit_batch(false).unwrap();
    let census = native.scene.coordinator.registry.witness_census();
    assert_eq!(census.unbound.get(&UnboundReason::LifecycleLoss), Some(&1));
    assert!(
        lost_with(&native.scene.coverage(caller), "use row could bind"),
        "{:?}",
        native.scene.coverage(caller)
    );
    native.scene.project(7, 2_000);
    native.scene.coordinator.commit_batch(false).unwrap();
    assert!(lost_with(
        &native.scene.coverage(caller),
        "use row could bind"
    ));
}

/// One writer-built INFO record for coordinator ingest tests: the
/// production return adapter packs the struct bytes and the shared
/// encoder emits the 176-byte record (spec §17.4).
fn info_record_bytes(
    kind: u8,
    struct_bytes: &[u8],
    endpoint: u32,
    cookie: u64,
    exec: u64,
    slot: u64,
    mechanism: u64,
) -> [u8; 176] {
    use p11scope_ebpf_common::inventory_info::{
        INFO_LAYOUT_LP64, INFO_RECORD_LEN, INFO_STATUS_OK, InfoHeader, encode_info_record,
    };
    use p11scope_ebpf_common::object_flow::{InfoReturnVerdict, InfoStart, adapter_info_return};
    use p11scope_ebpf_common::{FnByteReader, LinuxLayout};
    let base = 0x4000u64;
    let stash = InfoStart {
        info_ptr: base,
        slot,
        mechanism,
        kind,
        layout: INFO_LAYOUT_LP64,
        reserved: [0; 6],
    };
    let mut reader = FnByteReader(|address: u64, _: LinuxLayout, out: &mut [u8]| {
        let start = usize::try_from(address.wrapping_sub(base)).map_err(|_| ())?;
        out.copy_from_slice(struct_bytes.get(start..start + out.len()).ok_or(())?);
        Ok(())
    });
    let mut payload = [0u8; 120];
    assert!(matches!(
        adapter_info_return(&stash, 0, LinuxLayout::Lp64, &mut payload, &mut reader),
        InfoReturnVerdict::Emit(_)
    ));
    let header = InfoHeader {
        endpoint,
        kind,
        layout: INFO_LAYOUT_LP64,
        reserved0: 0,
        host_tgid: 7,
        reserved1: 0,
        task_cookie: cookie,
        exec_id: exec,
        slot,
        mechanism,
    };
    let mut out = [0u8; INFO_RECORD_LEN];
    assert!(encode_info_record(
        &mut out,
        &header,
        INFO_STATUS_OK,
        &payload
    ));
    out
}

fn scripted_token_struct() -> Vec<u8> {
    let mut bytes = vec![0u8; 208];
    bytes[32..64].copy_from_slice(&[b'M'; 32]);
    bytes[64..80].copy_from_slice(&[b'X'; 16]);
    bytes[96..104].copy_from_slice(&0x06u64.to_le_bytes());
    bytes[136..144].copy_from_slice(&255u64.to_le_bytes());
    bytes[144..152].copy_from_slice(&4u64.to_le_bytes());
    bytes[184..186].copy_from_slice(&[2, 6]);
    bytes[186..188].copy_from_slice(&[2, 7]);
    bytes
}

fn scripted_mechanism_struct() -> Vec<u8> {
    let mut bytes = vec![0u8; 24];
    bytes[0..8].copy_from_slice(&1024u64.to_le_bytes());
    bytes[8..16].copy_from_slice(&4096u64.to_le_bytes());
    bytes[16..24].copy_from_slice(&1u64.to_le_bytes());
    bytes
}

fn scripted_provider_struct() -> Vec<u8> {
    let mut bytes = vec![0u8; 88];
    bytes[0..2].copy_from_slice(&[3, 1]);
    bytes[2..9].copy_from_slice(b"SoftHSM");
    bytes[9..34].fill(b' ');
    bytes[40..48].copy_from_slice(&0u64.to_le_bytes());
    bytes[48..58].copy_from_slice(b"SoftHSM v2");
    bytes[58..80].fill(b' ');
    bytes[80..82].copy_from_slice(&[2, 6]);
    bytes
}

/// Keymeta Task 7 session drain (spec §17.4, §17.5): INFO batches
/// stage through the coordinator, which decodes each record,
/// resolves endpoint → module and the header identity → caller
/// incarnation, and ingests into the join. Bound rows join;
/// unbound and zero identities refuse with the named counted
/// `info_caller_unavailable` gap; records naming no admitted
/// module and undecodable records note registry gaps and drop;
/// a terminal backlog cut rides a gap too, while provisional
/// mid-run backlog records none.
#[test]
fn ingest_info_batch_resolves_joins_and_gaps() {
    use p11scope_ebpf_common::inventory_info::{
        INFO_KIND_MECHANISM, INFO_KIND_PROVIDER, INFO_KIND_TOKEN,
    };
    let (mut native, caller) = NativeScene::new();
    native.answer(7, 500, 41);
    let row = native.row(41, 1, 7, 100, 0);
    native.witness(vec![row]);
    let endpoint = native.scene.delta.endpoints[0].id.0;
    let module = native
        .scene
        .coordinator
        .registry
        .edges()
        .find(|edge| edge.caller == caller)
        .map(|edge| edge.module)
        .expect("bound witness stages its edge");
    let mut records = vec![
        info_record_bytes(
            INFO_KIND_PROVIDER,
            &scripted_provider_struct(),
            endpoint,
            41,
            1,
            0,
            0,
        ),
        info_record_bytes(
            INFO_KIND_TOKEN,
            &scripted_token_struct(),
            endpoint,
            41,
            1,
            3,
            0,
        ),
        info_record_bytes(
            INFO_KIND_MECHANISM,
            &scripted_mechanism_struct(),
            endpoint,
            41,
            1,
            3,
            0x1082,
        ),
        // Unbound image: refused with the caller gap.
        info_record_bytes(
            INFO_KIND_TOKEN,
            &scripted_token_struct(),
            endpoint,
            99,
            1,
            4,
            0,
        ),
        // Zero identity: refused with the caller gap.
        info_record_bytes(
            INFO_KIND_TOKEN,
            &scripted_token_struct(),
            endpoint,
            0,
            0,
            5,
            0,
        ),
    ];
    // Unknown endpoint: no admitted module.
    records.push(info_record_bytes(
        INFO_KIND_TOKEN,
        &scripted_token_struct(),
        999,
        41,
        1,
        6,
        0,
    ));
    // Undecodable record: bad version.
    let mut malformed = info_record_bytes(
        INFO_KIND_TOKEN,
        &scripted_token_struct(),
        endpoint,
        41,
        1,
        7,
        0,
    );
    malformed[48..50].copy_from_slice(&0xFFFFu16.to_le_bytes());
    records.push(malformed);
    let batch = crate::attach::capture::InfoBatch {
        domain: native.domain,
        records,
        malformed: 0,
        produced: 7,
        consumed: 7,
        loss: 0,
        terminal: false,
        failure: None,
        evidence_delta: [0; 6],
        evidence_error: None,
        complete: true,
        produced_fresh: true,
        produced_error: None,
        retired: false,
    };
    native.stage(NativeBatch::Info(batch));
    // Registry gaps stage until the batch commits.
    native.scene.coordinator.commit_batch(false).unwrap();
    let (providers, observations) = native.scene.coordinator.info.info_join.snapshot();
    assert_eq!(providers.len(), 1, "one provider row joins");
    assert!(providers.contains_key(&module));
    assert_eq!(observations.tokens.len(), 1, "one token row joins");
    assert_eq!(observations.tokens[0].slot, 3);
    assert_eq!(observations.tokens[0].module, module);
    assert_eq!(observations.tokens[0].caller, caller);
    assert_eq!(observations.tokens[0].pin_min_len, 4);
    assert!(observations.tokens[0].instance.is_none());
    assert_eq!(observations.mechanisms.len(), 1, "one mechanism row joins");
    assert_eq!(observations.mechanisms[0].mechanism, 0x1082);
    assert_eq!(
        observations.gaps.caller_unavailable, 2,
        "unbound and zero identities refuse"
    );
    let gaps: Vec<(&str, &str)> = native
        .scene
        .coordinator
        .registry
        .gaps()
        .iter()
        .map(|gap| (gap.subject.as_str(), gap.reason.as_str()))
        .collect();
    assert!(
        gaps.iter()
            .any(|(subject, reason)| subject.contains("provider info")
                && reason.contains("no admitted module")),
        "module-miss notes a gap: {gaps:?}"
    );
    assert!(
        gaps.iter()
            .any(|(subject, reason)| subject.contains("provider info")
                && reason.contains("failed validation")),
        "malformed notes a gap: {gaps:?}"
    );
    // Provisional mid-run backlog (submitted-but-undrained)
    // records no gap: only the terminal cut reports.
    let backlog = crate::attach::capture::InfoBatch {
        domain: native.domain,
        records: Vec::new(),
        malformed: 0,
        produced: 9,
        consumed: 7,
        loss: 2,
        terminal: false,
        failure: None,
        evidence_delta: [0; 6],
        evidence_error: None,
        complete: true,
        produced_fresh: true,
        produced_error: None,
        retired: false,
    };
    native.stage(NativeBatch::Info(backlog));
    native.scene.coordinator.commit_batch(false).unwrap();
    let gaps = native.scene.coordinator.registry.gaps();
    assert!(
        gaps.iter()
            .all(|gap| { !(gap.subject.contains("provider info") && gap.reason.contains("lost")) }),
        "provisional mid-run loss records no gap: {gaps:?}"
    );
    // A terminal cut with observed backlog rides a backlog gap,
    // never certified loss.
    let lossy = crate::attach::capture::InfoBatch {
        domain: native.domain,
        records: Vec::new(),
        malformed: 0,
        produced: 9,
        consumed: 7,
        loss: 2,
        terminal: true,
        failure: None,
        evidence_delta: [0; 6],
        evidence_error: None,
        complete: true,
        produced_fresh: true,
        produced_error: None,
        retired: true,
    };
    native.stage(NativeBatch::Info(lossy));
    native.scene.coordinator.commit_batch(false).unwrap();
    let gaps = native.scene.coordinator.registry.gaps();
    assert!(
        gaps.iter().any(|gap| gap.subject.contains("provider info")
            && gap.reason.contains("backlog: 2 record(s) observed at cut")),
        "a terminal cut with backlog notes a backlog gap: {gaps:?}"
    );
    assert!(
        gaps.iter()
            .all(|gap| { !(gap.subject.contains("provider info") && gap.reason.contains("lost")) }),
        "a terminal cut never certifies loss: {gaps:?}"
    );
}
