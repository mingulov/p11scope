
impl Ext4Rows<'_> {
    fn run_all(&mut self, work: &std::path::Path) -> Result<(), String> {
        // The live holder runs last: its AnchorNotInstalled note is
        // cumulative in the shared session, and any later no-run row
        // would fail its absolute-zero fallback assert.
        self.row_recycled(work)?;
        self.row_deleted_mapping(work)?;
        self.row_wrong_file(work)?;
        self.row_data_only(work)?;
        self.row_equal_bytes(work)?;
        self.row_live_copy(work)?;
        self.row_live_holder(work)?;
        Ok(())
    }

    /// Recycled identity, different bytes: the original holder maps
    /// the file and genuinely edges; then it exits (reaped), the path is
    /// deleted and re-created with different bytes under the recycled
    /// number, and a new holder maps the new file. The stale sweep
    /// refuses on both backends (probed once, holder exited). The kernel
    /// leg proves nothing (identity key, zero runs).
    fn row_recycled(&mut self, work: &std::path::Path) -> Result<(), String> {
        self.row_recycled_shape("recycled", vec![0xE5u8; 4096], false, work)
    }

    /// The recycled-identity shape shared by the recycled and
    /// equal-bytes rows: exit, delete-then-create, new holder, stale
    /// refusal. `bytes_must_equal` selects the G28 premise (identical
    /// bytes) over the differing-bytes premise.
    fn row_recycled_shape(
        &mut self,
        row: &str,
        new_bytes: Vec<u8>,
        bytes_must_equal: bool,
        work: &std::path::Path,
    ) -> Result<(), String> {
        eprintln!("D4_EXT4 start row={row}");
        let _ = work;
        let fs = Ext4Loop::new();
        let path = fs.mount.join("lib.so");
        let old_bytes = vec![0xE4u8; 8192];
        std::fs::write(&path, &old_bytes).map_err(|error| format!("ext4 {row} write: {error}"))?;
        let holder = SwapChild::spawn(&path);
        let stale_pid = holder.pid as u32;
        let stale_range = child_range(&holder);
        let sweep = holder.maps();
        let pre_line = find_line(&sweep, stale_range, *b"r-xp")?;
        let key = ObjectKey::of(&pre_line);
        let recorded = record_ext4_truth(stale_pid, stale_range, &path)?;
        assert_brsv_live(&recorded)?;
        // The recorded holder genuinely edges before the replacement: a
        // stale sweep that never edged would refuse vacuously. The pins
        // drop here — the open file would pin the inode across the
        // unlink and the number could never recycle.
        {
            let (pins, object) = ext4_pin(&path, key)?;
            let index = ext4_index(key, object, &pins);
            let live = d4_ext4_attribute_pid(stale_pid, sweep.clone(), &index);
            ext4_edge(stale_pid, key, &live, "userspace")?;
        }
        drop(holder);
        if std::fs::metadata(format!("/proc/{stale_pid}")).is_ok() {
            return Err(format!("ext4 {row}: the holder must be reaped"));
        }
        let (before, after) = replace_by_delete_create(&path, new_bytes, || {})?;
        if before != after {
            return Err(format!(
                "ext4 {row}: ino not recycled (was {before:?}, now {after:?})"
            ));
        }
        let current =
            std::fs::read(&path).map_err(|error| format!("ext4 {row} reread: {error}"))?;
        if current == old_bytes && !bytes_must_equal {
            return Err(format!("ext4 {row}: premise needs different bytes"));
        }
        if current != old_bytes && bytes_must_equal {
            return Err(format!("ext4 {row}: premise needs identical bytes"));
        }
        let anchor = SwapChild::spawn(&path);
        let anchor_pid = anchor.pid as u32;
        if anchor_pid == stale_pid {
            return Err(format!("ext4 {row}: pid reuse across the replacement"));
        }
        let anchor_range = child_range(&anchor);
        let anchor_snap = anchor.maps();
        let anchor_line = find_line(&anchor_snap, anchor_range, *b"r-xp")?;
        if ObjectKey::of(&anchor_line) != key {
            return Err(format!(
                "ext4 {row}: premise needs the recycled key live again"
            ));
        }
        let live_truth = record_ext4_truth(anchor_pid, anchor_range, &path)?;
        assert_brsv_live(&live_truth)?;
        let (pins, object) = ext4_pin(&path, key)?;
        let index = ext4_index(key, object, &pins);
        let userspace = d4_ext4_attribute_pid(stale_pid, sweep.clone(), &index);
        ext4_exited(stale_pid, &userspace, "userspace")?;
        if let Some(session) = self.session.as_deref_mut() {
            self.generation += 1;
            let (kernel, evidence) = d4_ext4_kernel_no_run_identity_for_pid(
                stale_pid,
                sweep,
                &pins,
                object,
                key,
                session,
                self.generation,
            );
            assert_ext4_outcome(
                stale_pid,
                &recorded,
                &live_truth,
                &userspace,
                &kernel,
                &evidence,
                Ext4Expect::RecycledRefused,
            )?;
        }
        eprintln!(
            "D4_EXT4 row={row} verdict=stale-refused target-{}",
            brsv_verdict(&recorded)
        );
        Ok(())
    }

    /// Deleted mapping (not inode reuse): the live holder keeps a
    /// ` (deleted)` line under the old number while temp+rename takes a
    /// fresh one, and both legs refuse the unusable line with the named
    /// loss. The stale key stays per-range (the pinned object is the
    /// replacement), but the kernel leg still proves nothing: the
    /// unusable line refuses before proof (zero runs).
    fn row_deleted_mapping(&mut self, work: &std::path::Path) -> Result<(), String> {
        eprintln!("D4_EXT4 start row=deleted-mapping");
        let _ = work;
        let fs = Ext4Loop::new();
        let path = fs.mount.join("lib.so");
        std::fs::write(&path, vec![0xE4u8; 8192])
            .map_err(|error| format!("ext4 deleted-mapping write: {error}"))?;
        let target = SwapChild::spawn(&path);
        let pre = target.maps();
        let pre_line = find_line(&pre, child_range(&target), *b"r-xp")?;
        let key = ObjectKey::of(&pre_line);
        let (old_ino, new_ino) = replace_file(&path, vec![0xE5u8; 4096])?;
        if old_ino == new_ino {
            return Err("ext4 deleted-mapping: temp+rename must take a fresh number".into());
        }
        let post = target.maps();
        let post_line = find_line_deleted(&post, child_range(&target))?;
        let anchor = SwapChild::spawn(&path);
        let a_snap = anchor.maps();
        let a_line = find_line(&a_snap, child_range(&anchor), *b"r-xp")?;
        if ObjectKey::of(&a_line) == key {
            return Err("ext4 deleted-mapping: premise needs a fresh number".into());
        }
        let (pins, object) = ext4_pin(&path, key)?;
        let index = ext4_index(key, object, &pins);
        let t_truth = record_ext4_truth(target.pid as u32, child_range(&target), &path)?;
        let a_truth = record_ext4_truth(anchor.pid as u32, child_range(&anchor), &path)?;
        let _ = (&pre_line, &post_line, &a_line);
        assert_brsv_changed(&t_truth)?;
        assert_brsv_live(&a_truth)?;
        let pid = target.pid as u32;
        let userspace = d4_ext4_attribute_pid(pid, post, &index);
        ext4_deleted(&userspace, "userspace")?;
        if let Some(session) = self.session.as_deref_mut() {
            self.generation += 1;
            let (kernel, evidence) = d4_ext4_kernel_no_run_stale_key_for_pid(
                pid,
                target.maps(),
                &pins,
                object,
                key,
                session,
                self.generation,
                Ext4Expect::DeletedMappingStaleKey,
            );
            assert_ext4_outcome(
                pid,
                &t_truth,
                &a_truth,
                &userspace,
                &kernel,
                &evidence,
                Ext4Expect::DeletedMappingStaleKey,
            )?;
        }
        eprintln!(
            "D4_EXT4 row=deleted-mapping verdict=named-refusal target-{}",
            brsv_verdict(&t_truth)
        );
        Ok(())
    }

    /// Live holder on ext4: the identity-key edge, with the kernel leg
    /// reaching it through the AnchorNotInstalled userspace fallback
    /// (never kernel parity).
    fn row_live_holder(&mut self, work: &std::path::Path) -> Result<(), String> {
        eprintln!("D4_EXT4 start row=live-holder");
        let _ = work;
        let fs = Ext4Loop::new();
        let path = fs.mount.join("lib.so");
        std::fs::write(&path, vec![0xE4u8; 8192])
            .map_err(|error| format!("ext4 live-holder write: {error}"))?;
        let anchor = SwapChild::spawn(&path);
        let target = SwapChild::spawn(&path);
        let a_snap = anchor.maps();
        let t_snap = target.maps();
        let a_line = find_line(&a_snap, child_range(&anchor), *b"r-xp")?;
        let t_line = find_line(&t_snap, child_range(&target), *b"r-xp")?;
        let key = ObjectKey::of(&a_line);
        let (pins, object) = ext4_pin(&path, key)?;
        let index = ext4_index(key, object, &pins);
        let t_truth = record_ext4_truth(target.pid as u32, child_range(&target), &path)?;
        let a_truth = record_ext4_truth(anchor.pid as u32, child_range(&anchor), &path)?;
        let _ = t_line;
        assert_brsv_live(&t_truth)?;
        assert_brsv_live(&a_truth)?;
        let pid = target.pid as u32;
        let userspace = d4_ext4_attribute_pid(pid, t_snap.clone(), &index);
        ext4_edge(pid, key, &userspace, "userspace")?;
        if let Some(session) = self.session.as_deref_mut() {
            self.generation += 1;
            let (kernel, evidence) = d4_ext4_kernel_live_holder_for_pid(
                pid,
                t_snap,
                &pins,
                object,
                key,
                session,
                self.generation,
            );
            assert_ext4_outcome(
                pid,
                &t_truth,
                &a_truth,
                &userspace,
                &kernel,
                &evidence,
                Ext4Expect::LiveHolderEdge,
            )?;
        }
        eprintln!(
            "D4_EXT4 row=live-holder verdict=identity-edge target-{}",
            brsv_verdict(&t_truth)
        );
        Ok(())
    }

    /// Wrong-file negative: the mapper names a different file, so no
    /// candidate exists on either backend.
    fn row_wrong_file(&mut self, work: &std::path::Path) -> Result<(), String> {
        eprintln!("D4_EXT4 start row=wrong-file");
        let _ = work;
        let fs = Ext4Loop::new();
        let held = fs.mount.join("lib.so");
        let other = fs.mount.join("other.so");
        std::fs::write(&held, vec![0xE4u8; 8192])
            .map_err(|error| format!("ext4 wrong-file write held: {error}"))?;
        std::fs::write(&other, vec![0xE5u8; 8192])
            .map_err(|error| format!("ext4 wrong-file write other: {error}"))?;
        let anchor = SwapChild::spawn(&held);
        let target = SwapChild::spawn(&other);
        let a_snap = anchor.maps();
        let t_snap = target.maps();
        let a_line = find_line(&a_snap, child_range(&anchor), *b"r-xp")?;
        let t_line = find_line(&t_snap, child_range(&target), *b"r-xp")?;
        let key = ObjectKey::of(&a_line);
        let (pins, object) = ext4_pin(&held, key)?;
        let index = ext4_index(key, object, &pins);
        let t_truth = record_ext4_truth(target.pid as u32, child_range(&target), &other)?;
        let a_truth = record_ext4_truth(anchor.pid as u32, child_range(&anchor), &held)?;
        let _ = t_line;
        assert_brsv_live(&t_truth)?;
        assert_brsv_live(&a_truth)?;
        let pid = target.pid as u32;
        let userspace = d4_ext4_attribute_pid(pid, t_snap.clone(), &index);
        ext4_no_candidate(&userspace, "userspace")?;
        if let Some(session) = self.session.as_deref_mut() {
            self.generation += 1;
            let (kernel, evidence) = d4_ext4_kernel_no_run_identity_for_pid(
                pid,
                t_snap,
                &pins,
                object,
                key,
                session,
                self.generation,
            );
            assert_ext4_outcome(
                pid,
                &t_truth,
                &a_truth,
                &userspace,
                &kernel,
                &evidence,
                Ext4Expect::WrongFileNone,
            )?;
        }
        eprintln!(
            "D4_EXT4 row=wrong-file verdict=parity-none target-{}",
            brsv_verdict(&t_truth)
        );
        Ok(())
    }

    /// Data-only negative: the mapper holds the file without execute
    /// permission, so proof demand stays zero on both backends.
    fn row_data_only(&mut self, work: &std::path::Path) -> Result<(), String> {
        eprintln!("D4_EXT4 start row=data-only");
        let _ = work;
        let fs = Ext4Loop::new();
        let path = fs.mount.join("lib.so");
        std::fs::write(&path, vec![0xE4u8; 8192])
            .map_err(|error| format!("ext4 data-only write: {error}"))?;
        let anchor = SwapChild::spawn(&path);
        let target = SwapChild::spawn_with(&[(&path, false)]);
        let a_snap = anchor.maps();
        let t_snap = target.maps();
        let a_line = find_line(&a_snap, child_range(&anchor), *b"r-xp")?;
        let t_line = find_line(&t_snap, child_range(&target), *b"r--p")?;
        let key = ObjectKey::of(&a_line);
        let (pins, object) = ext4_pin(&path, key)?;
        let index = ext4_index(key, object, &pins);
        let t_truth = record_ext4_truth(target.pid as u32, child_range(&target), &path)?;
        let a_truth = record_ext4_truth(anchor.pid as u32, child_range(&anchor), &path)?;
        let _ = t_line;
        assert_brsv_live(&t_truth)?;
        assert_brsv_live(&a_truth)?;
        let pid = target.pid as u32;
        let userspace = d4_ext4_attribute_pid(pid, t_snap.clone(), &index);
        ext4_no_candidate(&userspace, "userspace")?;
        if let Some(session) = self.session.as_deref_mut() {
            self.generation += 1;
            let (kernel, evidence) = d4_ext4_kernel_no_run_identity_for_pid(
                pid,
                t_snap,
                &pins,
                object,
                key,
                session,
                self.generation,
            );
            assert_ext4_outcome(
                pid,
                &t_truth,
                &a_truth,
                &userspace,
                &kernel,
                &evidence,
                Ext4Expect::DataOnlyNone,
            )?;
        }
        eprintln!(
            "D4_EXT4 row=data-only verdict=zero-demand target-{}",
            brsv_verdict(&t_truth)
        );
        Ok(())
    }

    /// G28 equal-bytes mutation: the same recycled shape, but the
    /// replacement carries identical bytes — equal bytes are not
    /// physical identity, so the stale sweep still refuses both ways.
    fn row_equal_bytes(&mut self, work: &std::path::Path) -> Result<(), String> {
        self.row_recycled_shape("equal-bytes", vec![0xE4u8; 8192], true, work)
    }

    /// Live byte-identical copy (not inode reuse): a second file with the
    /// same bytes under a FRESH number is mapped while the held file's
    /// holder lives, and both legs refuse the copy — equal bytes are not
    /// physical identity. The recycled rows refuse only because their
    /// holder exited; this row's holder lives, so a bytes-joining mutant
    /// would edge here.
    fn row_live_copy(&mut self, work: &std::path::Path) -> Result<(), String> {
        use std::os::unix::fs::MetadataExt as _;
        eprintln!("D4_EXT4 start row=live-copy");
        let _ = work;
        let fs = Ext4Loop::new();
        let held = fs.mount.join("lib.so");
        let copy = fs.mount.join("copy.so");
        let bytes = vec![0xE4u8; 8192];
        std::fs::write(&held, &bytes)
            .map_err(|error| format!("ext4 live-copy write held: {error}"))?;
        std::fs::write(&copy, &bytes)
            .map_err(|error| format!("ext4 live-copy write copy: {error}"))?;
        // Premise: identical bytes, different inodes.
        let held_bytes =
            std::fs::read(&held).map_err(|error| format!("ext4 live-copy reread held: {error}"))?;
        let copy_bytes =
            std::fs::read(&copy).map_err(|error| format!("ext4 live-copy reread copy: {error}"))?;
        if held_bytes != copy_bytes {
            return Err("ext4 live-copy: premise needs identical bytes".into());
        }
        let held_ino = std::fs::metadata(&held)
            .map_err(|error| format!("ext4 live-copy stat held: {error}"))?
            .ino();
        let copy_ino = std::fs::metadata(&copy)
            .map_err(|error| format!("ext4 live-copy stat copy: {error}"))?
            .ino();
        if held_ino == copy_ino {
            return Err("ext4 live-copy: premise needs a different inode".into());
        }
        let anchor = SwapChild::spawn(&held);
        let target = SwapChild::spawn(&copy);
        let a_snap = anchor.maps();
        let t_snap = target.maps();
        let a_line = find_line(&a_snap, child_range(&anchor), *b"r-xp")?;
        let t_line = find_line(&t_snap, child_range(&target), *b"r-xp")?;
        let key = ObjectKey::of(&a_line);
        if ObjectKey::of(&t_line) == key {
            return Err("ext4 live-copy: premise needs differing maps keys".into());
        }
        let (pins, object) = ext4_pin(&held, key)?;
        let index = ext4_index(key, object, &pins);
        let t_truth = record_ext4_truth(target.pid as u32, child_range(&target), &copy)?;
        let a_truth = record_ext4_truth(anchor.pid as u32, child_range(&anchor), &held)?;
        let _ = t_line;
        assert_brsv_live(&t_truth)?;
        assert_brsv_live(&a_truth)?;
        let pid = target.pid as u32;
        let userspace = d4_ext4_attribute_pid(pid, t_snap.clone(), &index);
        ext4_no_candidate(&userspace, "userspace")?;
        if let Some(session) = self.session.as_deref_mut() {
            self.generation += 1;
            let (kernel, evidence) = d4_ext4_kernel_no_run_identity_for_pid(
                pid,
                t_snap,
                &pins,
                object,
                key,
                session,
                self.generation,
            );
            assert_ext4_outcome(
                pid,
                &t_truth,
                &a_truth,
                &userspace,
                &kernel,
                &evidence,
                Ext4Expect::LiveCopyNone,
            )?;
        }
        eprintln!(
            "D4_EXT4 row=live-copy verdict=parity-none target-{}",
            brsv_verdict(&t_truth)
        );
        Ok(())
    }
}

fn child_range(child: &SwapChild) -> (u64, u64) {
    (child.address, child.address + 4096)
}
