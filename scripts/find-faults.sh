#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
# Looks for faults of `inventory` in a made-up world, without root and without a
# kernel: programs start, fork, call and end while the real code watches them,
# and each report is compared with what was. See src/inventory/world.rs.
#
#   scripts/find-faults.sh [SECONDS]        many courses, 60 seconds by default
#   scripts/find-faults.sh --course FILE    one course, with its whole report
#
# What a line of a course can say, beyond start, load, call, fork and end:
#   A enters x                  a call that does not return yet (A thread 2 ...)
#   A returns                   the call of the thread returns
#   A jumps out                 the thread leaves its call without returning
#   A opens a session in x      sessions have the same numbers in all programs
#   A closes session 1 in x
#   A makes a key in x
#   A signs with mechanism 1 in x
#   A loads x                   also late, in a program that was seen before
#   A is about to become another program
#                               the next program is seen, its start is recorded at
#                               the "A becomes another program" that follows
# Whatever number a course gives, the n-th thing that calls counts 2^n calls, from 2 on, so
# that a number in the report shows which calls it holds.
# A random course also has programs that start, call and end all between two
# things that p11scope does. A seed gives other courses than before 12-30.
#
# Each fault is shown once, with the shortest course that has it. Such a course
# can stand in src/inventory/world/tests.rs as it is printed.
#   P11SCOPE_COURSES_SEED=N        other courses; the same number, the same ones
#   P11SCOPE_COURSES_FAILING=FILE  writes the number and the fault of each failing
#                                  course, to compare two versions of p11scope
# About 200 courses a second on 12 processors after a build of some minutes;
# about 1,500 with CARGO_PROFILE_TEST_OPT_LEVEL=1, which takes longer to build.
set -euo pipefail

test=a_report_says_what_was
if [ "${1:-}" = --course ]; then
    P11SCOPE_COURSE=$(realpath -- "${2:?a file with a course}")
    export P11SCOPE_COURSE
    test=a_course_from_a_file
else
    export P11SCOPE_COURSES_SECONDS=${1:-60}
fi
cd "$(dirname "$0")/.."
umask 022
exec ./scripts/cargo.sh "+$(cat .release-rust-version)" test --locked --package p11scope --lib \
    --config 'profile.test.package."*".opt-level=2' --config 'profile.test.debug=0' \
    -- --exact "inventory::world::tests::$test" --nocapture
