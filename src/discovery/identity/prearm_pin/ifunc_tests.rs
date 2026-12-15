//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Ruling (c): an IFUNC export's offset names its resolver, so it never
//! becomes a pre-arm attach target (nor a disclosed non-executable row),
//! while the provider still proves through its presence (ruling D).
use super::*;

/// A provider whose getter is `ifunc` (or a plain twin), beside a
/// plain `C_Initialize` definition.
fn provider(dir: &std::path::Path, ifunc: bool) -> PathBuf {
    let getter = if ifunc {
        "static unsigned long real_gfl(void *l){(void)l;return 0;}\n\
         static void *resolve_gfl(void){return (void *)real_gfl;}\n\
         unsigned long C_GetFunctionList(void *l) __attribute__((ifunc(\"resolve_gfl\")));\n"
    } else {
        "unsigned long C_GetFunctionList(void *l){(void)l;return 0;}\n"
    };
    let src = dir.join(format!("ifunc-{ifunc}.c"));
    std::fs::write(
        &src,
        format!("{getter}unsigned long C_Initialize(void *p){{(void)p;return 0;}}\n"),
    )
    .unwrap();
    let so = dir.join(format!("ifunc-{ifunc}.so"));
    let built = std::process::Command::new("gcc")
        .args(["-shared", "-fPIC", "-o"])
        .arg(&so)
        .arg(&src)
        .status()
        .unwrap();
    assert!(built.success(), "gcc builds the ifunc={ifunc} provider");
    so
}

#[test]
fn ifunc_getter_is_never_a_prearm_attach_target() {
    let dir = tempfile::tempdir().unwrap();
    for (ifunc, want_proved) in [
        (false, vec!["C_GetFunctionList", "C_Initialize"]),
        (true, vec!["C_Initialize"]),
    ] {
        let path = provider(dir.path(), ifunc);
        let pinning = pin_prearm_proved_in_views_with_budget(
            &[path],
            &[],
            None,
            0,
            0,
            &mut CaptureWorkBudget::default(),
        )
        .expect("the provider proves");
        assert!(
            pinning.skipped.is_empty(),
            "ifunc={ifunc}: {:?}",
            pinning.skipped
        );
        assert_eq!(pinning.proved.len(), 1, "ifunc={ifunc}: one provider");
        let input = &pinning.proved[0].input;
        let mut proved: Vec<&str> = input.proved.iter().map(|(n, _)| n.as_str()).collect();
        proved.sort_unstable();
        assert_eq!(proved, want_proved, "ifunc={ifunc}: the attach targets");
        assert_eq!(
            input.non_executable,
            Vec::new(),
            "ifunc={ifunc}: no resolver row"
        );
    }
}
