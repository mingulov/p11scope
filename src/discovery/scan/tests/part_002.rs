
impl BracketFixture {
    /// Minimal independent x86 ELF header; the real ELF reader selects ABI.
    fn minimal_provider_elf(width: usize) -> Vec<u8> {
        let mut elf = vec![0u8; 64];
        elf[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', if width == 8 { 2 } else { 1 }, 1, 1]);
        elf[16..18].copy_from_slice(&3u16.to_le_bytes());
        elf[18..20].copy_from_slice(&(if width == 8 { 62u16 } else { 3 }).to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        if width == 8 {
            elf[52..54].copy_from_slice(&64u16.to_le_bytes());
            elf[54..56].copy_from_slice(&56u16.to_le_bytes());
            elf[58..60].copy_from_slice(&64u16.to_le_bytes());
        } else {
            elf[40..42].copy_from_slice(&52u16.to_le_bytes());
            elf[42..44].copy_from_slice(&32u16.to_le_bytes());
            elf[46..48].copy_from_slice(&40u16.to_le_bytes());
        }
        elf
    }

    fn populate_provider_memory(mem: &File, base: u64, width: usize) {
        let mut table = vec![0u8; 69 * width];
        table[..2].copy_from_slice(&[2, 40]);
        for slot in 0..68 {
            // Null slot plus own and dependency function targets.
            let pointer: u64 = match slot {
                0 => base + 0x1100,
                1 => 0,
                _ => 0x9100,
            };
            table[(slot + 1) * width..(slot + 2) * width]
                .copy_from_slice(&pointer.to_le_bytes()[..width]);
        }
        mem.write_all_at(&table, base + 0x4800).unwrap();
        for (slot, value) in [base + 0xb100, base + 0x4800, 0].into_iter().enumerate() {
            mem.write_all_at(
                &value.to_le_bytes()[..width],
                base + 0x7100 + (slot * width) as u64,
            )
            .unwrap();
        }
        mem.write_all_at(b"PKCS 11\0PRIVATE_READ_AHEAD_CANARY", base + 0xb100)
            .unwrap();
    }

    fn new(width: usize, populated: bool) -> Self {
        Self::with_providers(width, populated, &[])
    }

    /// Build `provider.so` plus `extra_names` at `0x10000 * index` ranges,
    /// creating all backing files up front and assigning names in strictly
    /// ascending `ObjectKey` order so `candidate_groups` visits
    /// `provider.so` then `extra_names` deterministically even when
    /// concurrent tempdir churn reuses freed lower inodes.
    fn with_providers(width: usize, populated: bool, extra_names: &[&str]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let view = ProcessView::open(ProcessViewId(71), std::process::id()).unwrap();
        let elf = Self::minimal_provider_elf(width);
        let total = 1 + extra_names.len();
        let mut staged = Vec::with_capacity(total);
        for index in 0..total {
            let stage_path = dir.path().join(format!(".stage-{index}"));
            std::fs::write(&stage_path, &elf).unwrap();
            let file = File::open(&stage_path).unwrap();
            let key = crate::discovery::identity::retained_object_key(
                &view,
                &file,
                &mut CaptureWorkBudget::default(),
            )
            .unwrap();
            staged.push((key, stage_path));
        }
        staged.sort_by_key(|(key, _)| *key);

        let mem = tempfile::tempfile().unwrap();
        mem.set_len(if total == 1 {
            0xc000
        } else {
            0x10000u64 * total as u64
        })
        .unwrap();

        let mut maps_a = String::new();
        let mut ordered_keys = Vec::with_capacity(total);
        let mut paths = Vec::with_capacity(total);
        for (index, ((expected_key, stage_path), final_name)) in staged
            .into_iter()
            .zip(std::iter::once("provider.so").chain(extra_names.iter().copied()))
            .enumerate()
        {
            let final_path = dir.path().join(final_name);
            std::fs::rename(&stage_path, &final_path).unwrap();
            let file = File::open(&final_path).unwrap();
            let key = crate::discovery::identity::retained_object_key(
                &view,
                &file,
                &mut CaptureWorkBudget::default(),
            )
            .unwrap();
            assert_eq!(key, expected_key);
            let identity = format!(
                "{:x}:{:x} {} {}",
                key.device.major,
                key.device.minor,
                key.inode,
                final_path.display()
            );
            let base = 0x10000u64 * index as u64;
            maps_a.push_str(&format!(
                "{:x}-{:x} r-xp 00000000 {identity}\n\
                     {:x}-{:x} rw-p 00002000 {identity}\n\
                     {:x}-{:x} r--p 00004000 {identity}\n",
                base + 0x1000,
                base + 0x2000,
                base + 0x4000,
                base + 0x6000,
                base + 0x7000,
                base + 0x8000,
            ));
            if index == 0 {
                maps_a.push_str("9000-a000 r-xp 00000000 08:01 999 /dependency.so\n");
            }
            maps_a.push_str(&format!(
                "{:x}-{:x} r-xp 00005000 {identity}\n",
                base + 0xb000,
                base + 0xc000,
            ));
            if populated {
                Self::populate_provider_memory(&mem, base, width);
            }
            ordered_keys.push(key);
            paths.push(final_path);
        }
        assert!(
            ordered_keys.windows(2).all(|w| w[0] < w[1]),
            "provider ObjectKeys must be strictly ascending: {ordered_keys:?}"
        );
        let mut paths = paths.into_iter();
        let path = paths.next().unwrap();
        let extra = paths.collect();
        Self {
            _dir: dir,
            path,
            extra,
            view,
            maps_b: maps_a.clone(),
            maps_a,
            mem,
            log: Default::default(),
            maps_reads: 0,
            before_b: None,
            fail_open_b: false,
            fail_read_b: false,
            fail_generation: false,
            fail_mem_open: false,
            expire_at_b: false,
            fail_clock_at_b: false,
            final_generation_spend: 0,
            mapped: None,
            exe_override: None,
            hole: None,
            held_magic: 0xef53,
        }
    }

    fn run(&mut self, budget: &mut CaptureWorkBudget) -> Result<ScanOutcome, String> {
        let hints = [self.path.clone()];
        self.run_with_hints(&hints, budget)
    }

    fn provider_paths(&self) -> Vec<PathBuf> {
        std::iter::once(self.path.clone())
            .chain(self.extra.iter().cloned())
            .collect()
    }

    fn run_with_hints(
        &mut self,
        hints: &[PathBuf],
        budget: &mut CaptureWorkBudget,
    ) -> Result<ScanOutcome, String> {
        let view = ProcessView::open(self.view.id(), self.view.pid()).unwrap();
        let hooks = HookRegistry::builtin();
        let outcome = scan_process_view_with_io(
            &ScanRequest {
                pid: view.pid(),
                hints,
                hooks: &hooks,
            },
            &view,
            budget,
            self,
        );
        self.log.borrow_mut().push("publication".into());
        outcome
    }

    fn run_examined_with_hints(
        &mut self,
        hints: &[PathBuf],
        budget: &mut CaptureWorkBudget,
    ) -> (ScanOutcome, Vec<ExaminedObject>) {
        let view = ProcessView::open(self.view.id(), self.view.pid()).unwrap();
        let hooks = HookRegistry::builtin();
        let (outcome, examined, _, _) = scan_view_with_examined(
            &ScanRequest {
                pid: view.pid(),
                hints,
                hooks: &hooks,
            },
            &view,
            budget,
            self,
            true,
        )
        .unwrap();
        self.log.borrow_mut().push("publication".into());
        (outcome, examined)
    }

    fn assert_refused(&mut self, budget: &mut CaptureWorkBudget, reason: &str) {
        let outcome = self
            .run(budget)
            .expect("refusals must carry evidence, not discard it in Err");
        assert_eq!(
            outcome
                .modules()
                .iter()
                .map(|m| m.tables.len() + m.interfaces.len())
                .sum::<usize>(),
            0,
            "unvalidated tables/interfaces escaped"
        );
        assert!(
            outcome
                .skipped()
                .iter()
                .any(|skip| skip.reason.contains(reason)),
            "missing explicit {reason:?}: {:?}",
            outcome.skipped()
        );
    }
}

#[test]
fn a_mapped_range_of_another_file_with_the_same_key_refuses_the_object() {
    use scopekit_identity::file::keys::StatFileId;
    let read = StatFileId::from_word(37, 9);

    // Every range is the opened file: scanned, and the module carries the
    // identity the later pin must reopen.
    let mut same = BracketFixture::new(8, true);
    same.mapped = Some((read, read));
    let outcome = same.run(&mut CaptureWorkBudget::default()).unwrap();
    let module = outcome
        .modules()
        .iter()
        .find(|module| module.path == same.path.display().to_string())
        .unwrap_or_else(|| panic!("{:?}", outcome.skipped()));
    assert_eq!(module.mapped_identity, Some(read));
    assert!(!module.tables.is_empty(), "{:?}", outcome.skipped());

    // Same maps key, but the target maps another subvolume's file
    // (btrfs): the object is refused, never scanned as the opened path.
    let mut other = BracketFixture::new(8, true);
    other.mapped = Some((read, StatFileId::from_word(47, 9)));
    let outcome = other.run(&mut CaptureWorkBudget::default()).unwrap();
    assert!(
        outcome
            .modules()
            .iter()
            .all(|module| module.path != other.path.display().to_string()),
        "{:?}",
        outcome.modules()
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains("names more than one file")),
        "{:?}",
        outcome.skipped()
    );
}

#[test]
fn p2_bracket_split_span_with_unchanged_generation() {
    let mut f = BracketFixture::new(8, true);
    let original = f
        .maps_b
        .lines()
        .find(|line| line.starts_with("4000-"))
        .unwrap()
        .to_owned();
    let identity = original.split_once("00002000 ").unwrap().1;
    f.maps_b = f.maps_b.replace(
        &original,
        &format!("4000-5000 rw-p 00002000 {identity}\n5000-6000 r--p 00003000 {identity}"),
    );
    f.assert_refused(
        &mut CaptureWorkBudget::default(),
        "memory scan refused: mapping changed during acquisition",
    );
    assert!(f.view.still_the_same());
}

#[test]
fn p2_bracket_function_dependency_full_mapping_equality() {
    for replacement in [
        "9000-a000 r-xp 00000010 08:01 999 /dependency.so",
        "9000-a000 r-xp 00000000 08:01 998 /dependency.so",
        "9000-a000 r-xp 00000000 08:02 999 /dependency.so",
        "9000-a000 r--p 00000000 08:01 999 /dependency.so",
        "9000-a000 r-xs 00000000 08:01 999 /dependency.so",
        "9080-a000 r-xp 00000000 08:01 999 /dependency.so",
        "9000-a000 r-xp 00000000 08:01 999 /replacement.so",
    ] {
        let mut f = BracketFixture::new(8, true);
        f.maps_b = f.maps_b.replace(
            "9000-a000 r-xp 00000000 08:01 999 /dependency.so",
            replacement,
        );
        f.assert_refused(
            &mut CaptureWorkBudget::default(),
            "mapping changed during acquisition",
        );
    }
}

#[test]
fn p2_bracket_span_end_both_abis() {
    for width in [8, 4] {
        let mut f = BracketFixture::new(width, true);
        f.maps_b = f.maps_b.replace("4000-6000", "4000-4810");
        f.assert_refused(
            &mut CaptureWorkBudget::default(),
            "mapping changed during acquisition",
        );
    }
}

#[test]
fn p2_bracket_empty_result_checks_changed_and_added_data() {
    for added in [false, true] {
        let mut f = BracketFixture::new(8, false);
        if added {
            let identity = f
                .maps_a
                .lines()
                .next()
                .unwrap()
                .split_once("00000000 ")
                .unwrap()
                .1;
            f.maps_b
                .push_str(&format!("d000-e000 rw-p 00006000 {identity}\n"));
        } else {
            f.maps_b = f.maps_b.replace("4000-6000", "4000-5000");
        }
        f.assert_refused(
            &mut CaptureWorkBudget::default(),
            "mapping changed during acquisition",
        );
    }
}

#[test]
fn p2_bracket_interface_descriptor_and_name_mapping() {
    for (old, new) in [("7000-8000", "7000-7110"), ("b000-c000", "b000-b110")] {
        let mut f = BracketFixture::new(8, true);
        f.maps_b = f.maps_b.replace(old, new);
        f.assert_refused(
            &mut CaptureWorkBudget::default(),
            "mapping changed during acquisition",
        );
        let reads = f
            .log
            .borrow()
            .iter()
            .filter(|event| event.starts_with("memory b100"))
            .count();
        assert_eq!(reads, 1, "validation must not dereference names again");
    }
}

#[test]
fn p2_bracket_blank_maps_b_is_unavailable() {
    let mut f = BracketFixture::new(8, true);
    f.maps_b = "\n".into();
    f.assert_refused(
        &mut CaptureWorkBudget::default(),
        "final mapping validation unavailable",
    );
}

#[test]
fn p2_bracket_unavailable_b() {
    for case in [
        "open",
        "read",
        "malformed",
        "overlap",
        "truncated",
        "empty",
        "bytes",
        "entries",
    ] {
        let mut f = BracketFixture::new(8, true);
        match case {
            "open" => f.fail_open_b = true,
            "read" => f.fail_read_b = true,
            "malformed" => f.maps_b.push_str("malformed\n"),
            "overlap" => f.maps_b.push_str("b000-d000 r--p 0 0:0 0\n"),
            "truncated" => {
                f.maps_b.pop();
            }
            "empty" => f.maps_b.clear(),
            "bytes" => f.maps_b.push_str(&format!(
                "d000-e000 r--p 0 0:0 0 /{}\n",
                "x".repeat(MAX_MAPS_BYTES as usize)
            )),
            "entries" => f
                .maps_b
                .push_str(&"d000-e000 r--p 0 0:0 0\n".repeat(MAX_MAP_ENTRIES + 1)),
            _ => unreachable!(),
        }
        let detail = match case {
            "open" => "injected maps B open failure",
            "read" => "injected maps B read failure",
            "malformed" => "invalid /proc maps line",
            "overlap" => "reversed or overlapping",
            "truncated" | "empty" => "empty or truncated",
            "bytes" => MAPS_CEILING_REASON,
            "entries" => MAPS_ENTRY_CEILING_REASON,
            _ => unreachable!(),
        };
        f.assert_refused(
            &mut CaptureWorkBudget::default(),
            &format!("{FINAL_MAPS_UNAVAILABLE_REASON}: {detail}"),
        );
        eprintln!("unavailable B case {case}: refused with {detail}");
    }
}

#[test]
fn p2_bracket_incomplete_a_never_scans() {
    let mut control = BracketFixture::new(8, true);
    assert_eq!(
        control
            .run(&mut CaptureWorkBudget::default())
            .unwrap()
            .modules()
            .len(),
        1
    );

    let mut f = BracketFixture::new(8, true);
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: f.maps_a.len() as u64 - 1,
    });
    f.assert_refused(
        &mut budget,
        "memory scan refused: initial mapping validation unavailable",
    );
    assert!(
        !f.log
            .borrow()
            .iter()
            .any(|event| event.starts_with("memory "))
    );

    let mut invalid = BracketFixture::new(8, true);
    invalid
        .maps_a
        .push_str("b000-d000 r--p 0 0:0 0 [overlap]\n");
    invalid.maps_b = invalid.maps_a.clone();
    invalid.assert_refused(
        &mut CaptureWorkBudget::default(),
        "memory scan refused: initial mapping validation unavailable: reversed or overlapping",
    );
    assert!(
        !invalid
            .log
            .borrow()
            .iter()
            .any(|event| event.starts_with("memory "))
    );
}

#[test]
fn p2_bracket_generation_loss_keeps_refusal() {
    let mut f = BracketFixture::new(8, true);
    f.fail_generation = true;
    f.assert_refused(
        &mut CaptureWorkBudget::default(),
        "memory scan refused: process generation changed during acquisition",
    );
}

#[test]
fn p2_bracket_b_consumes_capture_io_allowance() {
    let mut control = BracketFixture::new(8, true);
    let mut measured = CaptureWorkBudget::default();
    assert_eq!(
        control.run(&mut measured).unwrap().modules()[0]
            .tables
            .len(),
        1
    );
    let mut f = BracketFixture::new(8, true);
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        // Unfixed A-only cost plus less than one B snapshot.
        total_bytes: control
            .before_b
            .map_or(measured.attempted_io_bytes(), |b| b.0)
            + f.maps_b.len() as u64 / 2,
    });
    // Data-always (controller R1): an IO-starved bracket over a live
    // view keeps the decoded module with the failure named, never an
    // empty view — unlike the work-starved twin, which clears.
    let outcome = f.run(&mut budget).unwrap();
    assert_eq!(outcome.modules().len(), 1);
    assert_eq!(outcome.modules()[0].tables.len(), 1);
    assert!(
        !outcome.modules()[0].tables_scan_finished,
        "a kept module never claims a finished tables scan: {outcome:?}"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains("final mapping validation unavailable"))
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains("capture attempted-I/O ceiling")),
        "the IO exhaustion stays named: {:?}",
        outcome.skipped()
    );
    assert!(!outcome.mapping_scan_completed());
}

#[test]
fn p2_bracket_b_consumes_work_allowance() {
    let mut control = BracketFixture::new(8, true);
    let mut measured = CaptureWorkBudget::default();
    assert_eq!(
        control.run(&mut measured).unwrap().modules()[0]
            .tables
            .len(),
        1
    );
    let mut f = BracketFixture::new(8, true);
    let mut budget = CaptureWorkBudget::with_work_ceiling(
        control
            .before_b
            .map_or(measured.work_units_count(), |b| b.1)
            + 1,
    );
    // A work-starved bracket over a live view drops the decoded
    // module with the failure named: its pins cannot succeed, so the
    // bracket clears instead of publishing.
    let outcome = f.run(&mut budget).unwrap();
    assert!(
        outcome.modules().is_empty(),
        "a work-starved bracket publishes nothing: {outcome:?}"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains("final mapping validation unavailable"))
    );
    assert!(!outcome.mapping_scan_completed());
}

extern "C" fn ceiling_anchor() {}

/// Fill `count` table-candidate slots with distinct crafted tables
/// decoded against a synthetic map index, so the scan under test
/// meets a nearly saturated 512-candidate ceiling. The index is
/// synthetic — never the live `/proc/self/maps`, whose snapshot
/// tears under parallel-test mmap churn — with a writable data
/// range for the nominal table addresses and an executable file
/// range covering the slot targets. The direct decodes charge walk
/// work like any decode, so callers sizing a tight work ceiling
/// must saturate first and add the control run's `before_b` figure
/// on top of the spent saturation work.
fn saturate_table_candidates(budget: &mut CaptureWorkBudget, count: usize) {
    let anchor = ceiling_anchor as *const () as usize as u64;
    let exec_start = anchor & !0xfff;
    let data_start = exec_start + 0x10_0000;
    let maps = [
        MapEntry {
            start: exec_start,
            end: exec_start + 0x1000,
            file_offset: 0,
            permissions: *b"r-xp",
            device: Device { major: 8, minor: 1 },
            inode: 999,
            raw_path: Some(b"/synthetic/saturate-test".to_vec()),
        },
        MapEntry {
            start: data_start,
            end: data_start + 0x2000,
            file_offset: 0,
            permissions: *b"rw-p",
            device: Device { major: 0, minor: 0 },
            inode: 0,
            raw_path: None,
        },
    ];
    let map_index = MapIndex::new(&maps).expect("synthetic entries are sorted and disjoint");
    let data = &maps[1];
    let mut snapshot = vec![0u8; 2048];
    snapshot[..8].copy_from_slice(&0x2802u64.to_le_bytes());
    for slot in 0..255 {
        let at = 8 + slot * 8;
        snapshot[at..at + 8]
            .copy_from_slice(&(ceiling_anchor as *const () as usize as u64).to_le_bytes());
    }
    for table in 0..count {
        let address = data.start + table as u64 * 8;
        let decoded = decode_exact_table(
            &snapshot,
            address,
            LinuxLayout::Lp64,
            &map_index,
            budget,
            None,
        )
        .expect("a valid table decodes")
        .expect("all slots walkable");
        assert!(!decoded.entries.is_empty());
    }
    assert_eq!(
        budget.table_candidates_count(),
        count,
        "every saturation decode charges exactly one candidate"
    );
}

/// The table-decode ceiling names its remainder while a work-starved
/// bracket drops what it decoded: one provider fills the 512th
/// candidate slot, the other two are refused, the work budget
/// starves the final bracket, and the live view still pins the
/// process. The decoded module must be dropped with the bracket
/// failure named — a work-starved bracket never publishes, since
/// its pins cannot succeed — plus one counted gap for the two
/// undecoded files.
#[test]
fn work_starved_bracket_drops_decoded_tables_with_counted_undecoded_gap() {
    // Control: the same saturated ceiling with a healthy work budget.
    // One provider fills the 512th candidate slot, two are refused
    // per-file, and the bracket passes. Its scan-only work figure
    // sizes the test ceiling so exactly the bracket starves: refused
    // files break their sweep early, so a fully-decoding control
    // would oversize the ceiling and the bracket would pass.
    let mut control = BracketFixture::with_providers(8, true, &["provider2.so", "provider3.so"]);
    let mut control_budget = CaptureWorkBudget::default();
    saturate_table_candidates(&mut control_budget, MAX_TABLE_CANDIDATES - 1);
    let control_sat_work = control_budget.work_units_count();
    let control_outcome = control
        .run_with_hints(&control.provider_paths(), &mut control_budget)
        .unwrap();
    assert_eq!(
        control_outcome
            .modules()
            .iter()
            .filter(|module| !module.tables.is_empty())
            .count(),
        1,
        "the control decodes exactly the 512th candidate: {control_outcome:?}"
    );
    assert!(
        control_outcome.mapping_scan_completed(),
        "the control bracket passes: {control_outcome:?}"
    );

    let mut f = BracketFixture::with_providers(8, true, &["provider2.so", "provider3.so"]);
    let mut budget = CaptureWorkBudget::default();
    saturate_table_candidates(&mut budget, MAX_TABLE_CANDIDATES - 1);
    let scan_work = control
        .before_b
        .map_or(control_budget.work_units_count(), |b| b.1)
        - control_sat_work;
    budget.set_work_ceiling_for_test(budget.work_units_count() + scan_work + 1);
    let hints = f.provider_paths();
    let (outcome, examined) = f.run_examined_with_hints(&hints, &mut budget);

    let decoded: Vec<_> = outcome
        .modules()
        .iter()
        .filter(|module| !module.tables.is_empty())
        .collect();
    assert!(
        outcome.modules().is_empty(),
        "a work-starved bracket drops its decoded modules: {outcome:?}"
    );
    assert!(
        decoded.is_empty(),
        "no decoded table survives a work-starved bracket: {outcome:?}"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.subject == "table decode"
                && skip.reason
                    == "2 provider files were not decoded: table decode ceiling reached"),
        "one named, counted gap for the refused files: {:?}",
        outcome.skipped()
    );
    assert_eq!(
        outcome
            .skipped()
            .iter()
            .filter(
                |skip| skip.reason == "provider file was not decoded: table decode ceiling reached"
            )
            .count(),
        2,
        "one plain per-file ceiling row per refused file: {:?}",
        outcome.skipped()
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .all(|skip| !skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "no disappearance is claimed for refused files: {:?}",
        outcome.skipped()
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains("table decode ceiling reached")),
        "the ceiling itself stays named: {:?}",
        outcome.skipped()
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains("final mapping validation unavailable")),
        "the starved bracket stays explicit evidence: {:?}",
        outcome.skipped()
    );
    assert!(
        examined.is_empty(),
        "absence evidence still needs the full bracket: {examined:?}"
    );
    assert!(
        !outcome.mapping_scan_completed(),
        "a starved bracket never claims a completed mapping scan"
    );
}

/// Healthy twin: with no ceiling pressure every provider decodes,
/// the bracket passes, and no undecoded gap is invented.
#[test]
fn healthy_scan_decodes_all_providers_without_an_undecoded_gap() {
    let mut f = BracketFixture::with_providers(8, true, &["provider2.so", "provider3.so"]);
    let mut budget = CaptureWorkBudget::default();
    let hints = f.provider_paths();
    let outcome = f.run_with_hints(&hints, &mut budget).unwrap();
    assert_eq!(outcome.modules().len(), 3, "{outcome:?}");
    assert!(
        outcome
            .modules()
            .iter()
            .all(|module| module.tables.len() == 1),
        "{outcome:?}"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .all(|skip| !skip.reason.contains("were not decoded")
                && !skip.reason.contains("was not decoded")),
        "no undecoded gap without a refusal: {:?}",
        outcome.skipped()
    );
    assert!(outcome.mapping_scan_completed(), "{outcome:?}");
}

/// Refusal twin: a proven generation loss on a healthy budget still
/// drops every module and refuses nothing spuriously. The two
/// mixed-leg twins below prove the same when the other half
/// starves: a lost generation is never a budget reason, so the
/// every-failing-half keep never rescues it.
#[test]
fn proven_generation_loss_still_drops_modules_without_an_undecoded_gap() {
    let mut f = BracketFixture::new(8, true);
    f.fail_generation = true;
    let outcome = f.run(&mut CaptureWorkBudget::default()).unwrap();
    assert!(
        outcome.modules().is_empty(),
        "a proven loss keeps the fail-closed bracket: {outcome:?}"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .all(|skip| !skip.reason.contains("were not decoded")
                && !skip.reason.contains("was not decoded")),
        "no undecoded gap without a refusal: {:?}",
        outcome.skipped()
    );
    assert!(
        outcome.skipped().iter().any(|skip| skip
            .reason
            .contains("process generation changed during acquisition")),
        "the loss stays named: {:?}",
        outcome.skipped()
    );
}

/// Mixed-leg twin of the refusal above: the maps-B read starves the
/// DetailedLegacy I/O allowance (which sets no sticky stop) while
/// the generation check genuinely fails. The keep needs EVERY
/// failing half to name a budget reason, so the lost generation
/// keeps the fail-closed clear even though the other half starved.
#[test]
fn io_starved_bracket_with_a_proven_generation_loss_still_drops_modules() {
    let mut control = BracketFixture::new(8, true);
    let mut measured = CaptureWorkBudget::default();
    assert_eq!(control.run(&mut measured).unwrap().modules().len(), 1);
    let mut f = BracketFixture::new(8, true);
    f.fail_generation = true;
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: control
            .before_b
            .map_or(measured.attempted_io_bytes(), |b| b.0)
            + f.maps_b.len() as u64 / 2,
    });
    let outcome = f.run(&mut budget).unwrap();
    assert_eq!(
        budget.stopped_reason(),
        None,
        "DetailedLegacy I/O exhaustion sets no sticky stop: {outcome:?}"
    );
    assert!(
        outcome.modules().is_empty(),
        "a proven generation loss clears even when the other half starved: {outcome:?}"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains("final mapping validation unavailable")),
        "the starved half stays named: {:?}",
        outcome.skipped()
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains("capture attempted-I/O ceiling")),
        "the IO exhaustion stays named: {:?}",
        outcome.skipped()
    );
    assert!(
        outcome.skipped().iter().any(|skip| skip
            .reason
            .contains("process generation changed during acquisition")),
        "the loss stays named: {:?}",
        outcome.skipped()
    );
    assert!(!outcome.mapping_scan_completed());
}
