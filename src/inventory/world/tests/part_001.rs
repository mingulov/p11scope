/// The fifteen courses for one file change: three program shapes times five
/// moments. `setup` comes first (the scene), `change` is the event. Programs
/// run at the end: ended ones fold their rows away, which would hide whether
/// each call is in its row or in a gap with its number. With `two_late` the
/// second program starts after the change and loads what is current then.
fn change_courses(setup: &[&str], change: &str, two_late: bool) -> Vec<(String, String)> {
    const PUBLISH: &str = "p11scope has published";
    fn fragments(shape: &str) -> (&str, &str, &str) {
        match shape {
            "one" => (
                "A starts\nA loads x",
                "A calls x 3 times",
                "A calls x 2 times",
            ),
            "two" => (
                "A starts\nA loads x\nB starts\nB loads x",
                "A calls x 3 times\nB calls x 3 times",
                "A calls x 2 times\nB calls x 2 times",
            ),
            _ => (
                "A starts\nA loads x\nA loads y",
                "A calls x 3 times\nA calls y 3 times",
                "A calls x 2 times\nA calls y 2 times",
            ),
        }
    }
    let mut courses = Vec::new();
    for shape in ["one", "two", "second-lib"] {
        let (starts, calls1, calls2) = fragments(shape);
        let line = |words: &[&str]| {
            words
                .iter()
                .filter(|word| !word.is_empty())
                .copied()
                .collect::<Vec<_>>()
                .join("\n")
        };
        let late = two_late && shape == "two";
        let (starts, late_starts) = match late {
            true => ("A starts\nA loads x", "B starts\nB loads x"),
            false => (starts, ""),
        };
        let (calls1, late_calls1) = match late {
            true => ("A calls x 3 times", "B calls x 3 times"),
            false => (calls1, ""),
        };
        courses.push((
            format!("{shape}-before-first"),
            line(&[
                &setup.join("\n"),
                change,
                starts,
                late_starts,
                PUBLISH,
                calls1,
                late_calls1,
                PUBLISH,
                PUBLISH,
                calls2,
                PUBLISH,
                PUBLISH,
            ]),
        ));
        courses.push((
            format!("{shape}-between"),
            line(&[
                &setup.join("\n"),
                starts,
                PUBLISH,
                calls1,
                PUBLISH,
                PUBLISH,
                change,
                PUBLISH,
                late_starts,
                late_calls1,
                PUBLISH,
                calls2,
                PUBLISH,
                PUBLISH,
            ]),
        ));
        courses.push((
            format!("{shape}-same-refused"),
            line(&[
                &setup.join("\n"),
                starts,
                PUBLISH,
                calls1,
                PUBLISH,
                PUBLISH,
                change,
                "the next look refuses x",
                PUBLISH,
                late_starts,
                late_calls1,
                PUBLISH,
                calls2,
                PUBLISH,
                PUBLISH,
            ]),
        ));
        courses.push((
            format!("{shape}-same-missed"),
            line(&[
                &setup.join("\n"),
                starts,
                PUBLISH,
                calls1,
                PUBLISH,
                PUBLISH,
                change,
                "the next look misses A",
                PUBLISH,
                late_starts,
                late_calls1,
                PUBLISH,
                calls2,
                PUBLISH,
                PUBLISH,
            ]),
        ));
        courses.push((
            format!("{shape}-after-last"),
            line(&[
                &setup.join("\n"),
                starts,
                PUBLISH,
                calls1,
                PUBLISH,
                PUBLISH,
                calls2,
                PUBLISH,
                change,
                "the user stops p11scope",
            ]),
        ));
    }
    courses
}

/// Plays file-change courses and says which are red, with their faults.
fn red_courses(courses: &[(String, String)]) -> Vec<(String, Vec<Kind>)> {
    let mut red = Vec::new();
    for (name, words) in courses {
        let kinds = kinds(words);
        println!("{name}: {kinds:?}");
        if !kinds.is_empty() {
            red.push((name.clone(), kinds));
        }
    }
    red
}

/// The same file reported under a second device number: the R69 scene. The
/// kernel says the two views are one file. Red until one watched file keeps
/// one module key: nine of fifteen courses lose their post-switch calls to
/// gaps today.
#[test]
#[ignore = "known fault R69, red today: a second device number costs rows until one watched file keeps one module key"]
fn second_device_number_courses() {
    use crate::discovery::identity::{ScriptedAnswer, let_kernel_say_for_test};
    let_kernel_say_for_test(ScriptedAnswer::OneFile);
    let courses = change_courses(
        &["x is on an overlay"],
        "x gets a second device number",
        false,
    );
    let red = red_courses(&courses);
    assert!(
        red.is_empty(),
        "R69: a second device number costs rows: {red:?}"
    );
}

/// A new file at the library's path with new bytes: the R74 scene. Running
/// programs keep the old one; the second program starts after the change and
/// loads the new one.
#[test]
fn replaced_library_courses() {
    let courses = change_courses(&[], "x is replaced", true);
    let red = red_courses(&courses);
    assert!(
        red.is_empty(),
        "R74: a replaced library costs rows: {red:?}"
    );
}

/// The library's file written over in place: same inode, new bytes. Whoever
/// maps it maps what is live now.
#[test]
fn rewritten_library_courses() {
    let courses = change_courses(&[], "x is written over", false);
    let red = red_courses(&courses);
    assert!(
        red.is_empty(),
        "R74: a rewritten library costs rows: {red:?}"
    );
}

/// The library's file touched or linked: same bytes, new times or link count.
/// Both spellings play the fifteen courses.
#[test]
fn touched_library_courses() {
    let mut courses = change_courses(&[], "x is touched", false);
    for (name, _) in &mut courses {
        *name = format!("touched-{name}");
    }
    let mut linked = change_courses(&[], "x is linked", false);
    for (name, _) in &mut linked {
        *name = format!("linked-{name}");
    }
    courses.extend(linked);
    let red = red_courses(&courses);
    assert!(red.is_empty(), "R74: a touched library costs rows: {red:?}");
}

/// The library's first name goes away; the second stays.
#[test]
fn first_name_gone_courses() {
    let courses = change_courses(&[], "x loses its first name", false);
    let red = red_courses(&courses);
    assert!(
        red.is_empty(),
        "R74: losing the first name costs rows: {red:?}"
    );
}

/// The R74 shape: the proof goes missing while the new file's proof still
/// pends — one refused look, one missed look, after the new program maps it.
#[test]
fn proof_missing_during_new_file_proof() {
    const AFTER: &str = "A starts
                 A loads x
                 p11scope has published
                 A calls x 3 times
                 p11scope has published
                 p11scope has published
                 x is replaced
                 p11scope has published
                 B starts
                 B loads x
                 B calls x 3 times
                 p11scope has published";
    const THEN: &str = "A calls x 2 times
                 B calls x 2 times
                 p11scope has published
                 p11scope has published";
    let courses = [
        (
            "late-refused".to_string(),
            format!("{AFTER}\nthe next look refuses x\np11scope has published\n{THEN}"),
        ),
        (
            "late-missed".to_string(),
            format!("{AFTER}\nthe next look misses B\np11scope has published\n{THEN}"),
        ),
    ];
    let red = red_courses(&courses);
    assert!(
        red.is_empty(),
        "R74: a missing proof during the new file's proof costs rows: {red:?}"
    );
}
