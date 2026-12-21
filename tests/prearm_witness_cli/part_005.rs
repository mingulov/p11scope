use self::workload_ledger::validate_workload_ledger;

/// Negative controls for the ledger shape above: only the known
/// eight-counter ledger validates.
#[test]
fn workload_ledger_validator_requires_the_known_shape() {
    fn ledger(pairs: &[(&str, u64)]) -> BTreeMap<String, u64> {
        pairs
            .iter()
            .map(|(name, count)| ((*name).to_string(), *count))
            .collect()
    }
    let good = ledger(&[
        ("C_Initialize", 1),
        ("C_Finalize", 1),
        ("C_GetInfo", u64::from(ITERS)),
        ("C_GetSlotList", 10),
        ("C_GetSlotInfo", 5),
        ("C_GetTokenInfo", 5),
        ("C_GetMechanismList", 10),
        ("C_GetMechanismInfo", 5),
    ]);
    assert!(validate_workload_ledger(&good));
    // Silence never validates.
    assert!(!validate_workload_ledger(&BTreeMap::new()));
    // A missing counter never validates.
    let mut missing = good.clone();
    missing.remove("C_GetInfo");
    assert!(!validate_workload_ledger(&missing));
    // A cold Initialize (the workload never ran) never validates.
    let mut cold = good.clone();
    cold.insert("C_Initialize".to_string(), 0);
    assert!(!validate_workload_ledger(&cold));
    // A drifted hot count never validates.
    let mut drifted = good.clone();
    drifted.insert("C_GetInfo".to_string(), u64::from(ITERS) + 1);
    assert!(!validate_workload_ledger(&drifted));
    // An unexpected ninth counter never validates.
    let mut extra = good.clone();
    extra.insert("C_Extra".to_string(), 1);
    assert!(!validate_workload_ledger(&extra));
}

/// Key presence is load-bearing: a zero `C_GetMechanismInfo` is valid
/// (slots without mechanisms), so only the name check — not the
/// length or value checks — refuses a ledger that swaps the
/// mechanism-info counter for an unknown key.
#[test]
fn workload_ledger_validator_requires_every_counter_by_name() {
    fn ledger(pairs: &[(&str, u64)]) -> BTreeMap<String, u64> {
        pairs
            .iter()
            .map(|(name, count)| ((*name).to_string(), *count))
            .collect()
    }
    // Valid zero-mechanism ledger: every listed slot answered its
    // mechanism list with an empty set, so no mechanism info ran.
    let good = ledger(&[
        ("C_Initialize", 1),
        ("C_Finalize", 1),
        ("C_GetInfo", u64::from(ITERS)),
        ("C_GetSlotList", 2 * u64::from(ITERS)),
        ("C_GetSlotInfo", u64::from(ITERS)),
        ("C_GetTokenInfo", u64::from(ITERS)),
        ("C_GetMechanismList", u64::from(ITERS)),
        ("C_GetMechanismInfo", 0),
    ]);
    assert!(validate_workload_ledger(&good));
    // The same counts with the zero mechanism-info counter swapped
    // for an unknown key: length and relationships still hold, but
    // the required name is gone.
    let mut swapped = good.clone();
    swapped.remove("C_GetMechanismInfo");
    swapped.insert("C_Extra".to_string(), 1);
    assert!(
        !validate_workload_ledger(&swapped),
        "a swapped-out counter name never validates"
    );
}

/// The C fixture attempts one `C_GetSlotList` per iteration
/// unconditionally, plus one more per iteration that lists a
/// non-empty slot set — so the count is always within
/// `ITERS..=2 * ITERS`. Zero slot-list attempts on a successful run
/// are impossible and never validate.
#[test]
fn workload_ledger_validator_rejects_impossible_slot_list_counts() {
    fn ledger(pairs: &[(&str, u64)]) -> BTreeMap<String, u64> {
        pairs
            .iter()
            .map(|(name, count)| ((*name).to_string(), *count))
            .collect()
    }
    let good = ledger(&[
        ("C_Initialize", 1),
        ("C_Finalize", 1),
        ("C_GetInfo", u64::from(ITERS)),
        ("C_GetSlotList", 2 * u64::from(ITERS)),
        ("C_GetSlotInfo", u64::from(ITERS)),
        ("C_GetTokenInfo", u64::from(ITERS)),
        ("C_GetMechanismList", 2 * u64::from(ITERS)),
        ("C_GetMechanismInfo", u64::from(ITERS)),
    ]);
    assert!(validate_workload_ledger(&good));
    // Zero slot-list attempts are impossible on a successful run.
    let mut silent_slots = good.clone();
    silent_slots.insert("C_GetSlotList".to_string(), 0);
    silent_slots.insert("C_GetSlotInfo".to_string(), 0);
    silent_slots.insert("C_GetTokenInfo".to_string(), 0);
    silent_slots.insert("C_GetMechanismList".to_string(), 0);
    silent_slots.insert("C_GetMechanismInfo".to_string(), 0);
    assert!(
        !validate_workload_ledger(&silent_slots),
        "zero slot-list attempts cannot come from this fixture"
    );
    // Below the unconditional floor, and above the two-per-iteration cap.
    for bad in [u64::from(ITERS) - 1, 2 * u64::from(ITERS) + 1] {
        let mut out_of_range = good.clone();
        out_of_range.insert("C_GetSlotList".to_string(), bad);
        assert!(
            !validate_workload_ledger(&out_of_range),
            "C_GetSlotList = {bad} is outside ITERS..=2*ITERS"
        );
    }
    // Isolated bound violations: silent slots below the floor fail
    // only the lower bound, and consistent slot counters above the cap
    // fail only the upper bound.
    let mut below_floor = good.clone();
    below_floor.insert("C_GetSlotList".to_string(), u64::from(ITERS) - 1);
    below_floor.insert("C_GetSlotInfo".to_string(), 0);
    below_floor.insert("C_GetTokenInfo".to_string(), 0);
    below_floor.insert("C_GetMechanismList".to_string(), 0);
    below_floor.insert("C_GetMechanismInfo".to_string(), 0);
    assert!(!validate_workload_ledger(&below_floor));
    let mut above_cap = good.clone();
    above_cap.insert("C_GetSlotList".to_string(), 2 * u64::from(ITERS) + 1);
    above_cap.insert("C_GetSlotInfo".to_string(), u64::from(ITERS) + 1);
    above_cap.insert("C_GetTokenInfo".to_string(), u64::from(ITERS) + 1);
    above_cap.insert("C_GetMechanismList".to_string(), 2 * (u64::from(ITERS) + 1));
    above_cap.insert("C_GetMechanismInfo".to_string(), u64::from(ITERS) + 1);
    assert!(!validate_workload_ledger(&above_cap));
}

/// The C loop dictates the slot/mechanism relationships: slot info and
/// token info run once per listed slot, the mechanism list runs once
/// per slot plus once per slot with mechanisms, and mechanism info
/// runs at most once per slot. Ledgers breaking these shapes never
/// validate.
#[test]
fn workload_ledger_validator_requires_slot_mechanism_relationships() {
    fn ledger(pairs: &[(&str, u64)]) -> BTreeMap<String, u64> {
        pairs
            .iter()
            .map(|(name, count)| ((*name).to_string(), *count))
            .collect()
    }
    let good = ledger(&[
        ("C_Initialize", 1),
        ("C_Finalize", 1),
        ("C_GetInfo", u64::from(ITERS)),
        ("C_GetSlotList", 2 * u64::from(ITERS)),
        ("C_GetSlotInfo", u64::from(ITERS)),
        ("C_GetTokenInfo", u64::from(ITERS)),
        ("C_GetMechanismList", 2 * u64::from(ITERS)),
        ("C_GetMechanismInfo", u64::from(ITERS)),
    ]);
    assert!(validate_workload_ledger(&good));
    // Slot info and token info share one loop over the listed slots.
    let mut split_slots = good.clone();
    split_slots.insert("C_GetTokenInfo".to_string(), u64::from(ITERS) - 1);
    assert!(!validate_workload_ledger(&split_slots));
    // The mechanism list is one per slot plus one per slot with mechanisms.
    let mut drifted_mech_list = good.clone();
    drifted_mech_list.insert("C_GetMechanismList".to_string(), 2 * u64::from(ITERS) + 1);
    assert!(!validate_workload_ledger(&drifted_mech_list));
    // Mechanism info runs at most once per listed slot.
    let mut extra_mech_info = good.clone();
    extra_mech_info.insert("C_GetMechanismInfo".to_string(), u64::from(ITERS) + 1);
    assert!(!validate_workload_ledger(&extra_mech_info));
    // Listed slots without the second slot-list query are impossible:
    // every iteration that lists slots issues both queries.
    let mut slots_without_query = good.clone();
    slots_without_query.insert("C_GetSlotList".to_string(), u64::from(ITERS));
    assert!(!validate_workload_ledger(&slots_without_query));
    // Fewer listed slots than iterations with slots: every such
    // iteration lists at least one slot.
    let mut thin_slots = good.clone();
    thin_slots.insert("C_GetSlotInfo".to_string(), u64::from(ITERS) - 1);
    thin_slots.insert("C_GetTokenInfo".to_string(), u64::from(ITERS) - 1);
    thin_slots.insert("C_GetMechanismList".to_string(), 2 * (u64::from(ITERS) - 1));
    thin_slots.insert("C_GetMechanismInfo".to_string(), u64::from(ITERS) - 1);
    assert!(!validate_workload_ledger(&thin_slots));
    // More listed slots than the per-iteration 64-slot cap allows.
    let mut over_cap_slots = good.clone();
    over_cap_slots.insert("C_GetSlotList".to_string(), u64::from(ITERS) + 1);
    over_cap_slots.insert("C_GetSlotInfo".to_string(), 65);
    over_cap_slots.insert("C_GetTokenInfo".to_string(), 65);
    over_cap_slots.insert("C_GetMechanismList".to_string(), 65);
    over_cap_slots.insert("C_GetMechanismInfo".to_string(), 0);
    assert!(!validate_workload_ledger(&over_cap_slots));
    // Mechanism info for more slots than were listed, with a
    // consistent mechanism-list total: info still runs at most once
    // per listed slot.
    let mut over_mech_info = good.clone();
    over_mech_info.insert("C_GetMechanismInfo".to_string(), u64::from(ITERS) + 1);
    over_mech_info.insert("C_GetMechanismList".to_string(), 2 * u64::from(ITERS) + 1);
    assert!(!validate_workload_ledger(&over_mech_info));
}

/// A cold Finalize (the workload never finished) never validates.
#[test]
fn workload_ledger_validator_requires_hot_finalize() {
    fn ledger(pairs: &[(&str, u64)]) -> BTreeMap<String, u64> {
        pairs
            .iter()
            .map(|(name, count)| ((*name).to_string(), *count))
            .collect()
    }
    let good = ledger(&[
        ("C_Initialize", 1),
        ("C_Finalize", 1),
        ("C_GetInfo", u64::from(ITERS)),
        ("C_GetSlotList", 2 * u64::from(ITERS)),
        ("C_GetSlotInfo", u64::from(ITERS)),
        ("C_GetTokenInfo", u64::from(ITERS)),
        ("C_GetMechanismList", 2 * u64::from(ITERS)),
        ("C_GetMechanismInfo", u64::from(ITERS)),
    ]);
    assert!(validate_workload_ledger(&good));
    let mut cold = good.clone();
    cold.insert("C_Finalize".to_string(), 0);
    assert!(!validate_workload_ledger(&cold));
}

/// A shrinking list never validates: five listed slots with ten
/// mechanism-list attempts and zero mechanism-info calls means every
/// fill returned empty after a non-empty count, and ten slot-list
/// attempts with zero listed slots means every fill returned empty
/// after a non-empty count. The fixture refuses both shapes with
/// exit 3 (see the drift-stub twins), so a successful run never
/// emits them; the validator still refuses them if they appear.
#[test]
fn workload_ledger_validator_rejects_a_shrinking_list() {
    fn ledger(pairs: &[(&str, u64)]) -> BTreeMap<String, u64> {
        pairs
            .iter()
            .map(|(name, count)| ((*name).to_string(), *count))
            .collect()
    }
    let mech_drifted = ledger(&[
        ("C_Initialize", 1),
        ("C_Finalize", 1),
        ("C_GetInfo", u64::from(ITERS)),
        ("C_GetSlotList", 2 * u64::from(ITERS)),
        ("C_GetSlotInfo", u64::from(ITERS)),
        ("C_GetTokenInfo", u64::from(ITERS)),
        ("C_GetMechanismList", 2 * u64::from(ITERS)),
        ("C_GetMechanismInfo", 0),
    ]);
    assert!(
        !validate_workload_ledger(&mech_drifted),
        "a mechanism list that shrinks to zero never validates"
    );
    let slot_drifted = ledger(&[
        ("C_Initialize", 1),
        ("C_Finalize", 1),
        ("C_GetInfo", u64::from(ITERS)),
        ("C_GetSlotList", 2 * u64::from(ITERS)),
        ("C_GetSlotInfo", 0),
        ("C_GetTokenInfo", 0),
        ("C_GetMechanismList", 0),
        ("C_GetMechanismInfo", 0),
    ]);
    assert!(
        !validate_workload_ledger(&slot_drifted),
        "a slot list that shrinks to zero never validates"
    );
}

/// Steady control: the fixture exits clean against a stable stub and
/// its ledger validates through the shared producer.
#[test]
fn workload_fixture_accepts_a_stable_stub_ledger() {
    let dir = tempfile::tempdir().expect("cell dir");
    let workload = build_workload(dir.path());
    let stub = build_stub(dir.path(), "stable-stub", STABLE_STUB_C);
    let (status, ledger) = run_workload_against_stub(&workload, &stub, dir.path());
    assert!(status.success(), "a stable stub must exit clean: {status}");
    let counts = read_ledger_file(&ledger);
    assert!(
        validate_workload_ledger(&counts),
        "the stable stub ledger validates: {counts:?}"
    );
}

/// A mechanism list that reports one mechanism and fills zero fails
/// the fixture with exit 3 instead of emitting a ledger the
/// validator must refuse.
#[test]
fn workload_fixture_rejects_a_shrinking_mechanism_list() {
    let dir = tempfile::tempdir().expect("cell dir");
    let workload = build_workload(dir.path());
    let stub = build_stub(dir.path(), "drift-mech-stub", DRIFT_MECH_STUB_C);
    let (status, ledger) = run_workload_against_stub(&workload, &stub, dir.path());
    assert_eq!(
        status.code(),
        Some(3),
        "a shrinking mechanism list fails the fixture"
    );
    assert!(
        !ledger.is_file(),
        "no ledger is emitted on a fixture refusal"
    );
}

/// A slot list that reports one slot and fills zero fails the
/// fixture with exit 3 instead of emitting a ledger the validator
/// must refuse.
#[test]
fn workload_fixture_rejects_a_shrinking_slot_list() {
    let dir = tempfile::tempdir().expect("cell dir");
    let workload = build_workload(dir.path());
    let stub = build_stub(dir.path(), "drift-slot-stub", DRIFT_SLOT_STUB_C);
    let (status, ledger) = run_workload_against_stub(&workload, &stub, dir.path());
    assert_eq!(
        status.code(),
        Some(3),
        "a shrinking slot list fails the fixture"
    );
    assert!(
        !ledger.is_file(),
        "no ledger is emitted on a fixture refusal"
    );
}

/// Whether the exact module record names the private-mount holder as
/// its first loader: the reported executable must equal the holder's
/// own `/proc/<pid>/exe` spelling (`expected_exe`, read while it
/// lives). The holder lives for the whole capture, so its executable
/// is always readable at learn time and the finite unknown is not
/// accepted here (one-shot loaders in other cells keep their
/// allowance). A same-named program elsewhere is foreign evidence.
fn private_mount_loader_named(first_loaded_by: &serde_json::Value, expected_exe: &str) -> bool {
    first_loaded_by
        .get("exe")
        .and_then(|exe| exe.as_str())
        .is_some_and(|exe| exe == expected_exe)
}

/// Negative controls for the loader naming above: only the holder's
/// executable counts.
#[test]
fn private_mount_loader_naming_requires_the_holder_exe() {
    let expected = "/tmp/cell/p28-mnt-holder";
    assert!(private_mount_loader_named(
        &serde_json::json!({
            "exe": "/tmp/cell/p28-mnt-holder",
        }),
        expected
    ));
    // The finite unknown is refused here: the holder is always alive.
    assert!(!private_mount_loader_named(
        &serde_json::json!({
            "exe_unknown_reason": "loader exe link unreadable",
        }),
        expected
    ));
    // Another program's executable is foreign evidence.
    assert!(!private_mount_loader_named(
        &serde_json::json!({
            "exe": "/usr/bin/pkcs11-tool",
        }),
        expected
    ));
    // A missing loader record names nothing.
    assert!(!private_mount_loader_named(
        &serde_json::json!({}),
        expected
    ));
}

/// The holder's basename in another directory is foreign evidence:
/// only the holder's own executable spelling counts, not a
/// same-named program elsewhere.
#[test]
fn private_mount_loader_naming_rejects_the_same_basename_elsewhere() {
    let expected = "/tmp/cell/p28-mnt-holder";
    assert!(!private_mount_loader_named(
        &serde_json::json!({
            "exe": "/tmp/other/p28-mnt-holder",
        }),
        expected
    ));
    assert!(!private_mount_loader_named(
        &serde_json::json!({
            "exe": "/other/cell/p28-mnt-holder",
        }),
        expected
    ));
}

/// Whether the exact module record names the second-round tool as its
/// first loader: the reported executable must equal the tool's own
/// canonical path (`expected_exe`), or the finite unknown when the
/// round-1 loader already exited (its exe link unreadable at drain).
/// A same-named program elsewhere is foreign evidence.
fn second_round_loader_named(first_loaded_by: &serde_json::Value, expected_exe: &str) -> bool {
    first_loaded_by
        .get("exe")
        .and_then(|exe| exe.as_str())
        .is_some_and(|exe| exe == expected_exe)
        || first_loaded_by
            .get("exe_unknown_reason")
            .and_then(|reason| reason.as_str())
            == Some("loader exe link unreadable")
}

/// Healthy control and negative controls for the second-round loader
/// naming: the tool's exact executable or the finite unknown.
#[test]
fn second_round_loader_naming_requires_the_tool_exe_or_finite_unknown() {
    let expected = "/usr/bin/pkcs11-tool";
    assert!(second_round_loader_named(
        &serde_json::json!({
            "exe": "/usr/bin/pkcs11-tool",
        }),
        expected
    ));
    // The round-1 loader usually already exited at drain: the finite
    // unknown is accepted here (unlike the always-alive holder).
    assert!(second_round_loader_named(
        &serde_json::json!({
            "exe_unknown_reason": "loader exe link unreadable",
        }),
        expected
    ));
    // Another program's executable is foreign evidence.
    assert!(!second_round_loader_named(
        &serde_json::json!({
            "exe": "/usr/bin/other-tool",
        }),
        expected
    ));
    // A missing loader record names nothing.
    assert!(!second_round_loader_named(&serde_json::json!({}), expected));
}

/// The tool's basename in another directory is foreign evidence:
/// only the tool's own canonical spelling counts, not a same-named
/// program elsewhere.
#[test]
fn second_round_loader_naming_rejects_the_same_basename_elsewhere() {
    let expected = "/usr/bin/pkcs11-tool";
    assert!(!second_round_loader_named(
        &serde_json::json!({
            "exe": "/tmp/other/pkcs11-tool",
        }),
        expected
    ));
    assert!(!second_round_loader_named(
        &serde_json::json!({
            "exe": "/other/usr/bin/pkcs11-tool",
        }),
        expected
    ));
}

/// Exact counts in both directions against a validated ledger: every
/// ledger function observed exactly its count, and the total outside
/// the ledger. Silence passes this comparison — that is why the cell
/// validates the ledger shape first.
fn ledger_counts_match(
    observed: &BTreeMap<String, u64>,
    ledger: &BTreeMap<String, u64>,
) -> (bool, u64) {
    let mut exact = true;
    for (name, want) in ledger {
        if observed.get(name).copied().unwrap_or(0) != *want {
            exact = false;
        }
    }
    let spurious: u64 = observed
        .iter()
        .filter(|(name, _)| !ledger.contains_key(*name))
        .map(|(_, count)| count)
        .sum();
    (exact, spurious)
}

/// The count comparison, including its documented hole: silence
/// passes, so the ledger validator must gate it.
#[test]
fn ledger_counts_comparison_needs_the_validated_ledger() {
    let ledger: BTreeMap<String, u64> = [("C_Initialize".to_string(), 1)].into_iter().collect();
    let same = ledger.clone();
    assert_eq!(ledger_counts_match(&same, &ledger), (true, 0));
    let short: BTreeMap<String, u64> = BTreeMap::new();
    assert_eq!(ledger_counts_match(&short, &ledger), (false, 0));
    let mut noisy = ledger.clone();
    noisy.insert("C_Noisy".to_string(), 2);
    assert_eq!(ledger_counts_match(&noisy, &ledger), (true, 2));
    // The hole the validator closes: silence against silence.
    assert_eq!(
        ledger_counts_match(&BTreeMap::new(), &BTreeMap::new()),
        (true, 0)
    );
}

/// A provider learned from a private mount namespace (owner
/// acceptance): a tmpfs the observer sees is mounted before the
/// capture, so its superblock is marked at startup; a holder in a
/// private namespace (`unshare -m`) opens the provider copy there,
/// so its mount table carries the clone mount with an ID the
/// observer's table never holds. The learned staging must resolve
/// that ID through the loading process's mount table — through the
/// observer's table it reads "fd mount N is missing from the mount
/// table" and the file is lost.
///
/// The opener never maps the file, so no scan can cover it before
/// staging: learning wins deterministically (no scan/learn race).
/// Once staged, an ordinary workload maps the same copy from the
/// observer's namespace and its ledger-exact calls prove the staged
/// file counts. The capture is `profile --system` with no `--module`:
/// learning alone must find the file.
#[test]
#[ignore = "privileged: learned provider from a private mount namespace is learned and counted (root, BPF, SoftHSM, unshare, mount)"]
fn privileged_profile_system_learned_provider_private_mount_is_learned_and_counted() {
    fn next_line_within(capture: &mut GuardedChild, what: &str, within: Duration) -> String {
        let deadline = Instant::now() + within;
        loop {
            if let Some(pos) = capture.buf.iter().position(|b| *b == b'\n') {
                let line = capture.buf.drain(..=pos).collect::<Vec<_>>();
                return String::from_utf8(line).expect("child speaks UTF-8");
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(!remaining.is_zero(), "{what} silent for {within:?}");
            let mut pfd = libc::pollfd {
                fd: capture.fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: poll on our own pipe end.
            let ready = unsafe { libc::poll(&mut pfd, 1, remaining.as_millis() as i32) };
            assert!(ready > 0, "{what} silent for {within:?}");
            if pfd.revents & libc::POLLIN == 0 {
                panic!("{what}: pipe hung up");
            }
            let mut chunk = [0u8; 8192];
            // SAFETY: chunked read into a stack buffer.
            let got =
                unsafe { libc::read(capture.fd.as_raw_fd(), chunk.as_mut_ptr().cast(), 8192) };
            if got == 0 {
                panic!("{what}: EOF (child status: {:?})", capture.try_wait());
            }
            if got < 0 {
                assert_eq!(
                    std::io::Error::last_os_error().kind(),
                    std::io::ErrorKind::WouldBlock,
                    "{what} read"
                );
                continue;
            }
            capture.buf.extend_from_slice(&chunk[..got as usize]);
        }
    }
    fn wait_line(capture: &mut GuardedChild, what: &str, needle: &str) {
        loop {
            let line = next_line_within(capture, what, Duration::from_secs(300));
            if line.contains(needle) {
                return;
            }
        }
    }
    /// Waits up to `budget` for a line selected by `pred`, consuming
    /// lines; false on timeout (the caller fails on the verdict, with
    /// the report).
    fn wait_pred_within(
        capture: &mut GuardedChild,
        what: &str,
        budget: Duration,
        mut pred: impl FnMut(&str) -> bool,
    ) -> bool {
        let deadline = Instant::now() + budget;
        loop {
            if Instant::now() >= deadline {
                return false;
            }
            let line = next_line_within(capture, what, Duration::from_secs(60));
            if pred(&line) {
                return true;
            }
        }
    }

    let dir = tempfile::tempdir().expect("cell dir");
    let conf = init_token(dir.path());
    // Tmpfs mounted before the capture: the observer marks its
    // superblock at startup. The holder's private namespace clones
    // the mount with a new ID on the same superblock, so opens
    // still queue events while the ID stays foreign.
    let mnt = dir.path().join("mnt");
    let _tmpfs = TmpfsMount::mount(&mnt);
    // Brand-new provider file with a per-copy trailing nonce, so
    // inode and sha256 are unique to the cell and counts for its sha
    // can only come from this cell's workload.
    let copy = mnt.join(format!("libprivatemnt-{}-p28.so", std::process::id()));
    std::fs::copy(softhsm_path(), &copy).expect("copy provider to tmpfs");
    {
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&copy)
            .expect("open copy for append");
        let mut trailer = [0u8; 256];
        trailer[..8].copy_from_slice(&0x51u64.to_le_bytes());
        trailer[8..12].copy_from_slice(&std::process::id().to_le_bytes());
        file.write_all(&trailer).expect("append unseen bytes");
    }
    let holder = build_mnt_holder(dir.path());
    let workload = build_workload(dir.path());
    let go = dir.path().join("GO");
    let ledger = dir.path().join("ledger");

    let out = dir.path().join("out.json");
    let mut child = Command::new(bin())
        .args([
            "profile",
            "--system",
            "--duration",
            "600",
            "-o",
            out.to_str().expect("utf8 out"),
        ])
        .env("P11SCOPE_CAPTURE_DIAGNOSTICS", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn capture");
    let stderr = child.stderr.take().expect("capture stderr");
    let mut capture = GuardedChild::new(child, stderr);
    wait_line(&mut capture, "capture ready", READY_LINE);

    // The holder opens the copy in a private mount namespace and
    // never maps it: no fork, so the child pid is the holder pid
    // and kill-on-drop reaches it.
    let mut holder_child = Command::new("unshare")
        .args(["-m"])
        .arg(&holder)
        .arg(&copy)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn private-namespace holder");
    let holder_pid = holder_child.id();
    let holder_stdout = holder_child.stdout.take().expect("holder stdout");
    let mut holder_guarded = GuardedChild::new(holder_child, holder_stdout);
    let ready = holder_guarded.next_line("holder READY");
    let ready_pid: u32 = ready
        .strip_prefix("READY pid=")
        .unwrap_or_else(|| panic!("holder ready: {ready:?}"))
        .trim()
        .parse()
        .expect("holder ready pid");
    assert_eq!(
        ready_pid, holder_pid,
        "unshare must exec the holder without forking"
    );
    // Twin preconditions, proved while the holder is still alive: it
    // sits in another mount namespace, its tmpfs mount ID is absent
    // from the observer's table (the red shape) but present in its
    // own (the fix's resolution source), and it maps nothing (no
    // scan can cover the file before staging).
    let observer_ns = std::fs::read_link("/proc/self/ns/mnt").expect("observer mount ns");
    let holder_ns =
        std::fs::read_link(format!("/proc/{holder_pid}/ns/mnt")).expect("holder mount ns");
    assert_ne!(
        observer_ns, holder_ns,
        "the holder needs its own mount namespace"
    );
    let mnt_spelling = mnt.to_str().expect("utf8 mnt");
    let holder_mounts =
        std::fs::read_to_string(format!("/proc/{holder_pid}/mountinfo")).expect("holder mounts");
    let holder_row = holder_mounts
        .lines()
        .find(|line| line.split_whitespace().nth(4) == Some(mnt_spelling))
        .unwrap_or_else(|| panic!("holder mounts its tmpfs at {mnt_spelling}"));
    let holder_mnt_id = holder_row
        .split_whitespace()
        .next()
        .expect("holder mount id");
    let observer_mounts = std::fs::read_to_string("/proc/self/mountinfo").expect("observer mounts");
    assert!(
        !observer_mounts
            .lines()
            .any(|line| line.split_whitespace().next() == Some(holder_mnt_id)),
        "the holder mount ID must be foreign to the observer: {holder_mnt_id}"
    );
    let holder_maps =
        std::fs::read_to_string(format!("/proc/{holder_pid}/maps")).expect("holder maps");
    assert!(
        !holder_maps.contains("libprivatemnt-"),
        "the holder must map nothing of the copy"
    );

    // The holder's own executable spelling, read while it lives:
    // the staging gate and the final loader verdict below both bind
    // to it exactly (a same-named program elsewhere is foreign).
    let holder_exe = std::fs::read_link(format!("/proc/{holder_pid}/exe"))
        .expect("holder exe link")
        .to_str()
        .expect("utf8 holder exe")
        .to_owned();
    // The learning event itself (the fresh-staging record for the
    // exact copy, the holder loader, and one missed load): bounded,
    // so an unlearned file fails on the verdict below instead of
    // hanging. Then a few ordinary frames for the expedited attach,
    // so the workload measures steady-state catching, not arm
    // latency.
    let copy_display = copy.to_str().expect("utf8 copy path").to_owned();
    let staged_seen = wait_pred_within(
        &mut capture,
        "learned staging",
        Duration::from_secs(300),
        |line| is_fresh_staging_line_for(line, &copy_display, &holder_exe, 1),
    );
    std::thread::sleep(Duration::from_secs(10));
    // The workload maps the same copy from the observer's namespace
    // and issues its ledger-exact sequence after staging.
    let (mut driven, _workload_pid) =
        spawn_workload(&workload, &copy, &go, &ledger, &conf, false, false);
    std::fs::write(&go, b"go\n").expect("release the workload");
    let workload_status = driven.wait_expect("workload exit");
    assert!(workload_status.success(), "workload exits clean");
    let ledger_counts = read_ledger_file(&ledger);
    assert!(
        validate_workload_ledger(&ledger_counts),
        "the workload ledger must have its known eight-counter shape: {ledger_counts:?}"
    );
    // Operator stop: the report must still be written (data-always).
    // SAFETY: signalling our own capture child.
    assert_eq!(
        unsafe { libc::kill(capture.child.id() as i32, libc::SIGINT) },
        0,
        "signal capture"
    );
    let deadline = Instant::now() + Duration::from_secs(300);
    let status = loop {
        if let Some(status) = capture.try_wait() {
            break status;
        }
        assert!(Instant::now() < deadline, "capture would not exit");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(
        status.success() || status.code() == Some(130),
        "capture exits clean or as an operator interrupt: {status}"
    );
    let text = std::fs::read_to_string(&out).expect("read profile");
    let profile: serde_json::Value = serde_json::from_str(&text).expect("profile is JSON");

    let record = module_record(&profile, &copy);
    let observed = function_calls(&profile, record_sha256(record));
    let (counts_exact, spurious) = ledger_counts_match(&observed, &ledger_counts);
    // The provider is listed with the program that first loaded it.
    let first = record.get("first_loaded_by");
    let loader_named = first.is_some_and(|first| private_mount_loader_named(first, &holder_exe));
    let pre_attach_loads = first
        .and_then(|first| first.get("pre_attach_loads"))
        .and_then(|loads| loads.as_u64());
    let staged = profile["evidence"]["learned_staged_files"].as_u64();
    let first_use_gap = has_first_use_gap_record(&profile);
    assert!(
        staged_seen,
        "the learned staging line must name the copy (the file was not learned)"
    );
    assert!(
        learned_private_mount_accepts(
            loader_named,
            pre_attach_loads,
            staged,
            first_use_gap,
            counts_exact,
            spurious
        ),
        "the private-mount file must be learned and counted; loader named = \
         {loader_named} ({first:?}), pre_attach_loads = {pre_attach_loads:?}, staged = \
         {staged:?}, first-use gap = {first_use_gap}, counts exact = {counts_exact} \
         (observed: {observed:?}, ledger: {ledger_counts:?}), spurious = {spurious} \
         (evidence: {})",
        profile["evidence"]
    );
}
