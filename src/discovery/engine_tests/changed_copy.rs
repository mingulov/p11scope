//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
use super::file_read_tables::{full_provider, stopped_at};
use super::*;

/// The report shows a changed copy with these words behind its path. A library
/// that is really named so is a library as any other.
#[test]
fn a_library_named_like_a_changed_copy_is_none() {
    let dir = tempfile::tempdir().unwrap();
    let library = dir.path().join("p11 (changed copy)");
    std::fs::rename(
        full_provider(dir.path(), "0x2802", "", "exported"),
        &library,
    )
    .unwrap();
    let mut engine = member_stop_engine();
    engine.set_scope_start_ns(Some(1));
    let mut session = attaching_session();
    for at in [10, 20] {
        let mut process = LazyLoader::spawn(dir.path(), &library);
        process.send(b'L');
        process.wait_for(b"P11SCOPE_LAZY loaded\n");
        let mut io = ScriptedMemberStops::default();
        stopped_at(&mut io, process.pid(), &library, at - 1);
        engine.service_member_stops(&mut io, &mut session, Some(at));
        let staged = engine.inputs.prearm_input.as_ref().unwrap();
        assert_eq!(staged.pins.pinned().count(), 1, "one file, one object");
        assert_eq!(staged.inputs.len(), 1);
        assert_eq!(staged.inputs[0].path, library.to_string_lossy());
        assert!(!staged.inputs[0].changed_copy);
    }
}
