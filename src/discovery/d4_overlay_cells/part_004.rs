
impl OverlayRows<'_> {
    fn run_all(&mut self, work: &std::path::Path) -> Result<(), String> {
        self.row_lower(work)?;
        self.row_upper(work)?;
        self.row_two_mounts(work)?;
        if self.mode == XinoMode::Off {
            self.row_collision(work)?;
        }
        self.row_wrong_file(work)?;
        self.row_data_only(work)?;
        Ok(())
    }

    /// Lower mapper through the merge: the kernel leg edges on a real
    /// proof while the userspace leg yields the named no-fallback loss
    /// (no userspace-identity edge for overlay keys), on both lanes.
    /// (The N4 backing branch on lane A keeps its own expectation.)
    fn row_lower(&mut self, work: &std::path::Path) -> Result<(), String> {
        eprintln!("D4_OVERLAY start mode={:?} row=lower", self.mode);
        let fixture = OverlayFixture::mount(work, self.mode)?;
        std::fs::write(fixture.lower_path("lib.so"), vec![0xA1u8; 8192])
            .map_err(|error| format!("overlay lower write: {error}"))?;
        let xino = fixture.xino_verdict("lib.so")?;
        let merged = fixture.merged_path("lib.so");
        let anchor = SwapChild::spawn(&merged);
        let target = SwapChild::spawn(&merged);
        let a_snap = anchor.maps();
        let t_snap = target.maps();
        let a_line = find_line(&a_snap, anchor_range(&anchor), *b"r-xp")?;
        let t_line = find_line(&t_snap, target_range(&target), *b"r-xp")?;
        let key = ObjectKey::of(&a_line);
        let (pins, object) = overlay_pin(&merged, key)?;
        let index = overlay_index(key, object, &pins);
        let held = std::fs::File::open(&merged)
            .map_err(|error| format!("overlay lower held open: {error}"))?;
        let backing = fixture.lower_path("lib.so");
        let _ = t_line;
        let a_truth = record_truth(
            anchor.pid as u32,
            anchor_range(&anchor),
            &held,
            &backing,
            xino.clone(),
            None,
        )?;
        let t_truth = record_truth(
            target.pid as u32,
            target_range(&target),
            &held,
            &backing,
            xino.clone(),
            None,
        )?;
        let pid = target.pid as u32;
        let userspace = d4_overlay_attribute_pid(pid, t_snap.clone(), &index);
        let branch = takes_identity_key_branch(&t_truth, &a_truth);
        if branch {
            if self.lane != OverlayLane::A {
                return Err("unexpected backing rendering on lane B".into());
            }
            self.generation += 1;
            let (kernel, evidence) = d4_overlay_kernel_identity_key_for_pid(
                pid,
                t_snap,
                &pins,
                object,
                key,
                &mut *self.session,
                self.generation,
            );
            assert_overlay_outcome(
                pid,
                &t_truth,
                &a_truth,
                &userspace,
                &kernel,
                &evidence,
                OverlayExpect::IdentityKeyNoProof,
            )?;
            self.n4_active = true;
        } else {
            self.generation += 1;
            let (kernel, evidence) = d4_overlay_kernel_attribution_for_pid(
                pid,
                t_snap,
                &pins,
                object,
                key,
                &mut *self.session,
                self.generation,
            );
            assert_overlay_outcome(
                pid,
                &t_truth,
                &a_truth,
                &userspace,
                &kernel,
                &evidence,
                OverlayExpect::DivergenceK2,
            )?;
        }
        let verdict = if branch {
            "N4-identity-key-no-proof"
        } else {
            "k2-divergence"
        };
        eprintln!(
            "D4_OVERLAY mode={:?} row=lower lane={:?} verdict={} target-{}",
            self.mode,
            self.lane,
            verdict,
            truth_verdict(&t_truth)
        );
        Ok(())
    }

    /// Upper mapper after copy-up, anchor opened before: parity none on
    /// lane A (keys differ), D-C7-3 on lane B (stable overlay inode, a
    /// userspace no-fallback loss where the kernel correctly reports
    /// another file).
    fn row_upper(&mut self, work: &std::path::Path) -> Result<(), String> {
        eprintln!("D4_OVERLAY start mode={:?} row=upper", self.mode);
        let fixture = OverlayFixture::mount(work, self.mode)?;
        std::fs::write(fixture.lower_path("lib.so"), vec![0xB2u8; 8192])
            .map_err(|error| format!("overlay upper write: {error}"))?;
        let xino = fixture.xino_verdict("lib.so")?;
        let merged = fixture.merged_path("lib.so");
        let anchor = SwapChild::spawn(&merged);
        let a_snap = anchor.maps();
        let a_line = find_line(&a_snap, anchor_range(&anchor), *b"r-xp")?;
        let key = ObjectKey::of(&a_line);
        // The anchor opens before the copy-up: its mapping and the held
        // fd both name the lower file for the rest of the row.
        let (pins, object) = overlay_pin(&merged, key)?;
        trigger_copy_up(
            &merged,
            &fixture.upper_path("lib.so"),
            &fixture.lower_path("lib.so"),
        )?;
        let target = SwapChild::spawn(&merged);
        let t_snap = target.maps();
        let t_line = find_line(&t_snap, target_range(&target), *b"r-xp")?;
        let index = overlay_index(key, object, &pins);
        let held = std::fs::File::open(&merged)
            .map_err(|error| format!("overlay upper held open: {error}"))?;
        let pid = target.pid as u32;
        // xino-off × post-copy-up reads its userspace expectation from
        // recorded truth: non-persistent st_ino makes a fixed shape
        // dishonest, so consecutive map_files stats decide.
        let stable = if self.lane == OverlayLane::B && self.mode == XinoMode::Off {
            Some(map_files_stable(pid, target_range(&target))?)
        } else {
            None
        };
        let a_truth = record_truth(
            anchor.pid as u32,
            anchor_range(&anchor),
            &held,
            &fixture.lower_path("lib.so"),
            xino.clone(),
            None,
        )?;
        let t_truth = record_truth(
            pid,
            target_range(&target),
            &held,
            &fixture.upper_path("lib.so"),
            xino.clone(),
            stable,
        )?;
        let _ = t_line;
        let userspace = d4_overlay_attribute_pid(pid, t_snap.clone(), &index);
        let branch = takes_identity_key_branch(&t_truth, &a_truth);
        match self.lane {
            OverlayLane::A => {
                self.generation += 1;
                let (kernel, evidence) = d4_overlay_kernel_no_run_for_pid(
                    pid,
                    t_snap,
                    &pins,
                    object,
                    key,
                    &mut *self.session,
                    self.generation,
                    branch,
                );
                assert_overlay_outcome(
                    pid,
                    &t_truth,
                    &a_truth,
                    &userspace,
                    &kernel,
                    &evidence,
                    OverlayExpect::Parity(false),
                )?;
                if branch {
                    self.n4_active = true;
                }
            }
            OverlayLane::B => {
                if branch {
                    return Err("unexpected backing rendering on lane B".into());
                }
                self.generation += 1;
                let (kernel, evidence) = d4_overlay_kernel_attribution_for_pid(
                    pid,
                    t_snap,
                    &pins,
                    object,
                    key,
                    &mut *self.session,
                    self.generation,
                );
                assert_overlay_outcome(
                    pid,
                    &t_truth,
                    &a_truth,
                    &userspace,
                    &kernel,
                    &evidence,
                    OverlayExpect::DivergenceC73,
                )?;
            }
        }
        eprintln!(
            "D4_OVERLAY mode={:?} row=upper lane={:?} verdict={} target-{}",
            self.mode,
            self.lane,
            match self.lane {
                OverlayLane::A if branch => "N4-identity-key-no-proof",
                OverlayLane::A => "parity-none",
                OverlayLane::B => "D-C7-3",
            },
            truth_verdict(&t_truth)
        );
        Ok(())
    }

    /// The same lower through two mounts (shared lowerdir, fresh upper
    /// and work): D-C7-2 on lane A (equal backing keys: the kernel
    /// correctly reports the same underlying file while the userspace
    /// side reports a named mismatch) and parity none on lane B
    /// (distinct overlay devices).
    fn row_two_mounts(&mut self, work: &std::path::Path) -> Result<(), String> {
        eprintln!("D4_OVERLAY start mode={:?} row=two-mounts", self.mode);
        let fixture = OverlayFixture::mount(work, self.mode)?;
        std::fs::write(fixture.lower_path("lib.so"), vec![0xC3u8; 8192])
            .map_err(|error| format!("overlay two-mounts write: {error}"))?;
        let xino = fixture.xino_verdict("lib.so")?;
        let second = fixture.mount_second(work, "2")?;
        assert_shared_lower(&fixture.merged.mountpoint, &second.mountpoint)?;
        let anchor = SwapChild::spawn(&fixture.merged_path("lib.so"));
        let target = SwapChild::spawn(&second.mountpoint.join("lib.so"));
        let a_snap = anchor.maps();
        let t_snap = target.maps();
        let a_line = find_line(&a_snap, anchor_range(&anchor), *b"r-xp")?;
        let t_line = find_line(&t_snap, target_range(&target), *b"r-xp")?;
        let key = ObjectKey::of(&a_line);
        let (pins, object) = overlay_pin(&fixture.merged_path("lib.so"), key)?;
        let index = overlay_index(key, object, &pins);
        let held = std::fs::File::open(fixture.merged_path("lib.so"))
            .map_err(|error| format!("overlay two-mounts held open: {error}"))?;
        let backing = fixture.lower_path("lib.so");
        let _ = t_line;
        let a_truth = record_truth(
            anchor.pid as u32,
            anchor_range(&anchor),
            &held,
            &backing,
            xino.clone(),
            None,
        )?;
        let t_truth = record_truth(
            target.pid as u32,
            target_range(&target),
            &held,
            &backing,
            xino.clone(),
            None,
        )?;
        let pid = target.pid as u32;
        let userspace = d4_overlay_attribute_pid(pid, t_snap.clone(), &index);
        let rendered_backing = takes_identity_key_branch(&t_truth, &a_truth);
        match self.lane {
            OverlayLane::A if rendered_backing => {
                self.generation += 1;
                let (kernel, evidence) = d4_overlay_kernel_identity_key_for_pid(
                    pid,
                    t_snap,
                    &pins,
                    object,
                    key,
                    &mut *self.session,
                    self.generation,
                );
                assert_overlay_outcome(
                    pid,
                    &t_truth,
                    &a_truth,
                    &userspace,
                    &kernel,
                    &evidence,
                    OverlayExpect::IdentityKeyNoProof,
                )?;
                self.n4_active = true;
            }
            OverlayLane::A => {
                self.generation += 1;
                let (kernel, evidence) = d4_overlay_kernel_attribution_for_pid(
                    pid,
                    t_snap,
                    &pins,
                    object,
                    key,
                    &mut *self.session,
                    self.generation,
                );
                assert_overlay_outcome(
                    pid,
                    &t_truth,
                    &a_truth,
                    &userspace,
                    &kernel,
                    &evidence,
                    OverlayExpect::DivergenceC72(false, true),
                )?;
            }
            OverlayLane::B => {
                if rendered_backing {
                    return Err("unexpected backing rendering on lane B".into());
                }
                self.generation += 1;
                let (kernel, evidence) = d4_overlay_kernel_no_run_for_pid(
                    pid,
                    t_snap,
                    &pins,
                    object,
                    key,
                    &mut *self.session,
                    self.generation,
                    false,
                );
                assert_overlay_outcome(
                    pid,
                    &t_truth,
                    &a_truth,
                    &userspace,
                    &kernel,
                    &evidence,
                    OverlayExpect::Parity(false),
                )?;
            }
        }
        let verdict = if rendered_backing && self.lane == OverlayLane::A {
            "N4-identity-key-no-proof"
        } else {
            match self.lane {
                OverlayLane::A => "D-C7-2",
                OverlayLane::B => "parity-none",
            }
        };
        eprintln!(
            "D4_OVERLAY mode={:?} row=two-mounts lane={:?} verdict={} target-{}",
            self.mode,
            self.lane,
            verdict,
            truth_verdict(&t_truth)
        );
        Ok(())
    }

    /// Two different files with equal real inode numbers on the two
    /// layers (xino-off mode only): parity none on lane A (each layer
    /// keeps its own real device in the maps key) and a named-mismatch
    /// negative on lane B (overlay s_dev plus the real inode collides).
    fn row_collision(&mut self, work: &std::path::Path) -> Result<(), String> {
        eprintln!("D4_OVERLAY start mode={:?} row=collision", self.mode);
        let fixture = OverlayFixture::mount(work, self.mode)?;
        let (lower_name, upper_name) = equal_ino_pair(&fixture)?;
        let xino = fixture.xino_verdict(&lower_name)?;
        let lower_bytes = std::fs::read(fixture.lower_path(&lower_name))
            .map_err(|error| format!("overlay collision read lower: {error}"))?;
        let upper_bytes = std::fs::read(fixture.upper_path(&upper_name))
            .map_err(|error| format!("overlay collision read upper: {error}"))?;
        assert_ne!(
            lower_bytes, upper_bytes,
            "the colliding pair must be different files"
        );
        let anchor = SwapChild::spawn(&fixture.merged_path(&lower_name));
        let target = SwapChild::spawn(&fixture.merged_path(&upper_name));
        let a_snap = anchor.maps();
        let t_snap = target.maps();
        let a_line = find_line(&a_snap, anchor_range(&anchor), *b"r-xp")?;
        let t_line = find_line(&t_snap, target_range(&target), *b"r-xp")?;
        let key = ObjectKey::of(&a_line);
        let (pins, object) = overlay_pin(&fixture.merged_path(&lower_name), key)?;
        let index = overlay_index(key, object, &pins);
        let held = std::fs::File::open(fixture.merged_path(&lower_name))
            .map_err(|error| format!("overlay collision held open: {error}"))?;
        let _ = t_line;
        let a_truth = record_truth(
            anchor.pid as u32,
            anchor_range(&anchor),
            &held,
            &fixture.lower_path(&lower_name),
            xino.clone(),
            None,
        )?;
        let t_truth = record_truth(
            target.pid as u32,
            target_range(&target),
            &held,
            &fixture.upper_path(&upper_name),
            xino.clone(),
            None,
        )?;
        let pid = target.pid as u32;
        let userspace = d4_overlay_attribute_pid(pid, t_snap.clone(), &index);
        let branch = takes_identity_key_branch(&t_truth, &a_truth);
        match self.lane {
            OverlayLane::A => {
                self.generation += 1;
                let (kernel, evidence) = d4_overlay_kernel_no_run_for_pid(
                    pid,
                    t_snap,
                    &pins,
                    object,
                    key,
                    &mut *self.session,
                    self.generation,
                    branch,
                );
                assert_overlay_outcome(
                    pid,
                    &t_truth,
                    &a_truth,
                    &userspace,
                    &kernel,
                    &evidence,
                    OverlayExpect::Parity(false),
                )?;
                if branch {
                    self.n4_active = true;
                }
            }
            OverlayLane::B => {
                if branch {
                    return Err("unexpected backing rendering on lane B".into());
                }
                self.generation += 1;
                let (kernel, evidence) = d4_overlay_kernel_attribution_for_pid(
                    pid,
                    t_snap,
                    &pins,
                    object,
                    key,
                    &mut *self.session,
                    self.generation,
                );
                assert_overlay_outcome(
                    pid,
                    &t_truth,
                    &a_truth,
                    &userspace,
                    &kernel,
                    &evidence,
                    OverlayExpect::Negative,
                )?;
            }
        }
        eprintln!(
            "D4_OVERLAY mode={:?} row=collision lane={:?} verdict={} target-{}",
            self.mode,
            self.lane,
            match self.lane {
                OverlayLane::A if branch => "N4-identity-key-no-proof",
                OverlayLane::A => "parity-none",
                OverlayLane::B => "named-mismatch-negative",
            },
            truth_verdict(&t_truth)
        );
        Ok(())
    }

    /// Wrong-file negative: the mapper names a different file, so no
    /// candidate exists on either lane or backend.
    fn row_wrong_file(&mut self, work: &std::path::Path) -> Result<(), String> {
        eprintln!("D4_OVERLAY start mode={:?} row=wrong-file", self.mode);
        let fixture = OverlayFixture::mount(work, self.mode)?;
        std::fs::write(fixture.lower_path("lib.so"), vec![0xE5u8; 8192])
            .map_err(|error| format!("overlay wrong-file write held: {error}"))?;
        std::fs::write(fixture.lower_path("other.so"), vec![0xE6u8; 8192])
            .map_err(|error| format!("overlay wrong-file write other: {error}"))?;
        let xino = fixture.xino_verdict("lib.so")?;
        let anchor = SwapChild::spawn(&fixture.merged_path("lib.so"));
        let target = SwapChild::spawn(&fixture.merged_path("other.so"));
        let a_snap = anchor.maps();
        let t_snap = target.maps();
        let a_line = find_line(&a_snap, anchor_range(&anchor), *b"r-xp")?;
        let t_line = find_line(&t_snap, target_range(&target), *b"r-xp")?;
        let key = ObjectKey::of(&a_line);
        let (pins, object) = overlay_pin(&fixture.merged_path("lib.so"), key)?;
        let index = overlay_index(key, object, &pins);
        let held = std::fs::File::open(fixture.merged_path("lib.so"))
            .map_err(|error| format!("overlay wrong-file held open: {error}"))?;
        let _ = t_line;
        let a_truth = record_truth(
            anchor.pid as u32,
            anchor_range(&anchor),
            &held,
            &fixture.lower_path("lib.so"),
            xino.clone(),
            None,
        )?;
        let t_truth = record_truth(
            target.pid as u32,
            target_range(&target),
            &held,
            &fixture.lower_path("other.so"),
            xino.clone(),
            None,
        )?;
        let pid = target.pid as u32;
        let userspace = d4_overlay_attribute_pid(pid, t_snap.clone(), &index);
        let branch = takes_identity_key_branch(&t_truth, &a_truth);
        if branch && self.lane != OverlayLane::A {
            return Err("unexpected backing rendering on lane B".into());
        }
        self.generation += 1;
        let (kernel, evidence) = d4_overlay_kernel_no_run_for_pid(
            pid,
            t_snap,
            &pins,
            object,
            key,
            &mut *self.session,
            self.generation,
            branch,
        );
        assert_overlay_outcome(
            pid,
            &t_truth,
            &a_truth,
            &userspace,
            &kernel,
            &evidence,
            OverlayExpect::Parity(false),
        )?;
        if branch {
            self.n4_active = true;
        }
        let verdict = if branch {
            "N4-identity-key-no-proof"
        } else {
            "parity-none"
        };
        eprintln!(
            "D4_OVERLAY mode={:?} row=wrong-file lane={:?} verdict={} target-{}",
            self.mode,
            self.lane,
            verdict,
            truth_verdict(&t_truth)
        );
        Ok(())
    }

    /// Data-only negative: the mapper holds the file without execute
    /// permission, so proof demand stays zero on both backends.
    fn row_data_only(&mut self, work: &std::path::Path) -> Result<(), String> {
        eprintln!("D4_OVERLAY start mode={:?} row=data-only", self.mode);
        let fixture = OverlayFixture::mount(work, self.mode)?;
        std::fs::write(fixture.lower_path("lib.so"), vec![0xD0u8; 8192])
            .map_err(|error| format!("overlay data-only write: {error}"))?;
        let xino = fixture.xino_verdict("lib.so")?;
        let merged = fixture.merged_path("lib.so");
        let anchor = SwapChild::spawn(&merged);
        let target = SwapChild::spawn_with(&[(&merged, false)]);
        let a_snap = anchor.maps();
        let t_snap = target.maps();
        let a_line = find_line(&a_snap, anchor_range(&anchor), *b"r-xp")?;
        let t_line = find_line(&t_snap, target_range(&target), *b"r--p")?;
        let key = ObjectKey::of(&a_line);
        let (pins, object) = overlay_pin(&merged, key)?;
        let index = overlay_index(key, object, &pins);
        let held = std::fs::File::open(&merged)
            .map_err(|error| format!("overlay data-only open: {error}"))?;
        let _ = t_line;
        let backing = fixture.lower_path("lib.so");
        let a_truth = record_truth(
            anchor.pid as u32,
            anchor_range(&anchor),
            &held,
            &backing,
            xino.clone(),
            None,
        )?;
        let t_truth = record_truth(
            target.pid as u32,
            target_range(&target),
            &held,
            &backing,
            xino.clone(),
            None,
        )?;
        let pid = target.pid as u32;
        let userspace = d4_overlay_attribute_pid(pid, t_snap.clone(), &index);
        let branch = takes_identity_key_branch(&t_truth, &a_truth);
        if branch && self.lane != OverlayLane::A {
            return Err("unexpected backing rendering on lane B".into());
        }
        self.generation += 1;
        let (kernel, evidence) = d4_overlay_kernel_no_run_for_pid(
            pid,
            t_snap,
            &pins,
            object,
            key,
            &mut *self.session,
            self.generation,
            branch,
        );
        assert_overlay_outcome(
            pid,
            &t_truth,
            &a_truth,
            &userspace,
            &kernel,
            &evidence,
            OverlayExpect::DataOnly,
        )?;
        if branch {
            self.n4_active = true;
        }
        let verdict = if branch {
            "N4-identity-key-no-proof"
        } else {
            "zero-demand"
        };
        eprintln!(
            "D4_OVERLAY mode={:?} row=data-only lane={:?} verdict={} target-{}",
            self.mode,
            self.lane,
            verdict,
            truth_verdict(&t_truth)
        );
        Ok(())
    }
}

fn anchor_range(child: &SwapChild) -> (u64, u64) {
    (child.address, child.address + 4096)
}

fn target_range(child: &SwapChild) -> (u64, u64) {
    (child.address, child.address + 4096)
}

/// Production K1 twins: one caller through the PRODUCTION deep-scan
/// guard (`mapped_file_guard` + `ProcScanIo` + the production
/// original-file witness) over live loop-overlay inputs, in the B16
/// direction. The stale twin refuses with the finite gap; the fresh
/// twin joins exactly; the budget twin proves exhaustion refuses
/// without running a query. Refusing every overlay caller would fail
/// acceptance, so the fresh join is asserted strictly wherever the
/// kernel proof can run.
///
/// Lane A (pre-6.8) renders the backing inode in maps. The stale row
/// asserts its exact production shape per rendering: a witness refusal
/// when the fixture takes the witness-requiring shape, the legacy
/// `(dev, ino)` refusal when the stale mapping already separates —
/// both with exact spend — and the truth record pins which rendering
/// the lane took. The fresh row joins through the witness on both
/// lanes. Nothing skips by lane. Where the kernel proof cannot run at
/// all (no BTF/task_vma on the tier), the fresh row asserts the exact
/// unavailable gap instead of the join — still a refusal, never
/// silence — while the capable lane-B hosts prove the join strictly.
fn k1_witness_capable() -> bool {
    crate::attach::identity_iter::ensure_kernel_identity_btf().is_ok()
}

/// Mirror the production deep-scan call site over live inputs: open the
/// held file, resolve its held identity through the budget cache plus
/// the IO (exactly like `scan_view_examined_mode`), group the target's
/// live maps like production, and run the real guard plus the provider
/// prove step, exactly as the production group loop does for a provider
/// file. Returns the join outcome and the global witness-query delta
/// across the call.
fn k1_production_guard(
    pid: u32,
    merged: &std::path::Path,
    key: ObjectKey,
    maps: &[MapEntry],
    budget: &mut crate::discovery::scan::CaptureWorkBudget,
    io: &mut crate::discovery::scan::ProcScanIo,
) -> Result<(Result<(), String>, u64), String> {
    use crate::discovery::overlay_witness::witness_stats_for_test;
    use crate::discovery::scan::{ScanIo, candidate_groups, mapped_file_guard, witness_join};
    use scopekit_identity::file::guard::GuardOutcome;
    use crate::process::{ProcessView, ProcessViewId};
    let view = ProcessView::open(ProcessViewId::for_test(pid), pid)
        .map_err(|error| format!("k1 production view {pid}: {error}"))?;
    let file = std::fs::File::open(merged)
        .map_err(|error| format!("k1 production held open {}: {error}", merged.display()))?;
    let held = budget
        .retained_mapped_identity(&file)
        .or_else(|| io.held_identity(&file));
    let groups = candidate_groups(maps);
    let group = groups
        .get(&key)
        .ok_or_else(|| format!("k1 production: key {key:?} has no candidate group"))?;
    let (before, _) = witness_stats_for_test();
    let guarded = mapped_file_guard(io, &view, held, key, group, budget);
    let result = match guarded {
        Err(reason) => Err(reason),
        Ok(GuardOutcome::Proven) => Ok(()),
        Ok(GuardOutcome::UnprovenOverlay { range }) => match held {
            Some(held) => match witness_join(io, &view, &file, &held, key, range, budget) {
                Some(reason) => Err(reason),
                None => Ok(()),
            },
            None => Err("k1 production: unproven join without a held file".into()),
        },
    };
    let (after, _) = witness_stats_for_test();
    Ok((result, after.saturating_sub(before)))
}

/// Retry the production guard across transient witness-infrastructure
/// loss. A vCPU deschedule longer than 10ms trips the identity
/// file-descriptor census and the query fail-closes unavailable; that
/// exercises the fail-closed path, not the join/refuse logic the row
/// asserts. Each attempt carries the fresh scan budget a later
/// production pass would, spends exactly one query, and re-reads the
/// child's maps; only the unavailable gap retries, at most three
/// attempts. Systematic unavailability still fails: the third strike
/// returns the outcome. Returns the outcome, the total queries spent,
/// and the attempts used.
fn k1_production_guard_retry(
    label: &str,
    pid: u32,
    merged: &std::path::Path,
    key: ObjectKey,
    maps: &dyn Fn() -> Vec<MapEntry>,
) -> Result<(Result<(), String>, u64, u32), String> {
    use crate::discovery::overlay_witness::UnprovenFile;
    let mut total = 0u64;
    for attempt in 1..=3u32 {
        let live = maps();
        let mut budget = crate::discovery::scan::CaptureWorkBudget::default();
        let mut io = crate::discovery::scan::ProcScanIo::new();
        let (result, queries) = k1_production_guard(pid, merged, key, &live, &mut budget, &mut io)?;
        total += queries;
        if io.witness_used() != 1 || queries != 1 {
            return Err(format!(
                "{label}: attempt {attempt} spent {} queries and ran {queries}, not one",
                io.witness_used()
            ));
        }
        let retry =
            matches!(&result, Err(reason) if UnprovenFile::told_by(reason) == Some(UnprovenFile::NoAnswer)) && attempt < 3;
        if retry {
            eprintln!("K1_DEEP_SCAN {label} attempt {attempt}: transient unavailable, retrying");
            continue;
        }
        return Ok((result, total, attempt));
    }
    unreachable!("k1 {label}: retry loop returns on attempt 3");
}

/// Stale-negative twin (privileged): in the B16 direction the observer
/// holds the post-copy-up (upper) file while the target still runs the
/// pre-copy-up (lower) mapping; the production guard must refuse. Lane B
/// refuses with the finite gap after exactly one witness query; lane A
/// asserts its exact shape per rendering (witness or legacy refusal),
/// pinned against the truth record.
#[test]
#[ignore = "root: loop overlay mounts drive the production original-file witness"]
fn privileged_k1_deep_scan_stale_lower_refuses() {
    overlay_preflight().expect("overlay preconditions hold");
    let lane = OverlayLane::detect().expect("overlay lane detects");
    for mode in [XinoMode::On, XinoMode::Off, XinoMode::SameFs] {
        let work = tempfile::tempdir().unwrap();
        k1_stale_row(work.path(), mode, lane)
            .unwrap_or_else(|error| panic!("mode {mode:?}: {error}"));
    }
    eprintln!(
        "K1_DEEP_SCAN direction=stale-lower lane={lane:?} modes=on,off,same-fs verdict=refuse"
    );
}
