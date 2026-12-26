<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Changelog

All notable changes to p11scope are recorded here. Versions follow
[Semantic Versioning](https://semver.org/). Report schema identifiers are
versioned separately and are opaque, exact dispatch keys.

## [Unreleased]

### Changed

- Builds use Rust 1.101.0. The container helper stays on 1.99.1 until the
  official Rust images for 1.101.0 are published.

### Fixed

- A missing right now reads the same in every command, with advice that works
  where p11scope runs (container, child user namespace, root started with
  fewer rights), and a refused read of another process names the capability
  instead of asking for root.
- With different library files at one path, as in two containers, a report
  could say "complete" although the function table of one of them was never
  found and its program had ended. That gap now stays in the report.
- `run` whose startup failed after the hooks were set, and whose last read of
  the counters failed too, wrote a report with no function rows that did not
  say the counts are unknown. The report now has `snapshot_failure`
  and names it as a cause, in the JSON and in the coverage line.
- `inventory --cgroup` counted no library in a pass in which one library's
  file had changed, was deleted or could not be read. Only that file is now
  left out and named in the report, as without `--cgroup`.
- A running program could be taken for an ended one when p11scope could not
  check it (no pidfd for it, and `/proc` not readable just then): later calls
  could lose their row or hooks, and the report said that the program had
  ended. Now what is held for it stays until a later pass can tell.
- `inventory --key-operations` could start without key sizes, or not at all
  for a while, because one library's file changed or was deleted between the
  scan and the setting of the hooks. A library with other bytes, or whose file
  could not be checked in time, is now left out alone and named in the report;
  the others are tracked in full. A deleted file with the same bytes is tracked
  for the programs that still use it, except on an overlay file system (in a
  container): there it cannot be checked again, so it is left out and named
  as changed.
- `profile` and `trace` could show no mechanism and no session although the
  program signed with SoftHSM 2.7: they were lost as soon as the program
  loaded another provider, for example through p11-kit on Fedora. The same
  could happen to any provider first seen while a scan was cut short. The
  report now names a provider whose calls are only counted, such as
  p11-kit's proxy.
- With `--module-only`, a function whose probe was refused is no longer also
  reported as one the file does not export.
- A library line of `inventory` with a total now says for how many of its
  programs the use is unknown.
- The `inventory` text no longer says "counted exactly for the last N" about
  a row whose counting had ended before the report was written.
- `inventory` could leave calls out of a row without saying so. A program that
  had the library loaded before p11scope set its probes lost every call it
  made until then, and its row read "counted exactly". The row now says that
  the library was mapped before the watch started and that earlier calls are
  not counted, as it already did for a program without counted calls. In the
  JSON, `edges[].entries.coverage.uncounted_before_ns` gives the instant, and
  the total of ended programs has `mapped_before_watch` and
  `uncounted_before_max_ns` (all new). Where nothing recorded shows whether a
  running program loaded the library before that instant, the row says that
  calls before the watch started may be missing: `maybe_uncounted_before_ns`,
  and `maybe_mapped_before_watch` and `maybe_uncounted_before_max_ns` for
  ended programs (all new). `profile` and `trace` name the
  libraries that were mapped before the watch started in one line.
  `inventory diff` does not compare the new fields.
- A record that arrives after its process has ended is no longer read in a
  new process that got the same pid: the call it reports is named as lost
  instead. See [KI-20](docs/known-limitations.md#ki-20) for the two cases
  that cannot be told apart.
- On a machine that had been suspended since it started, a pause at the
  wrong moment could make `inventory` take a program for a younger one and
  report its first call as a gap instead of under its name.
- `--module` with a file that no process uses, such as the old path of a
  snap or an updated package, waited the whole capture and said so only at
  the end, among the gaps. `inventory`, `profile` and `trace` now say it
  after the first look, name a file of the same name that is in use, and
  begin the summary with it. A path through a symbolic link that exists only
  on the host, given in a container, now finds its file.
- `profile --system` and `trace --system` now keep to `--module` and
  `--exclude-module` for a provider that they notice only when a program opens
  its file. Before, such a file was hooked and shown although it was excluded or
  was not among the named ones, and it could make the report partial.
- `--track-short-lived` on btrfs (the default of Fedora) showed
  every program that ended early as `unknown`; it now says what the program
  links to there as on other file systems. Kernels of openSUSE show other
  device numbers and still read `unknown` (docs/known-limitations.md).
- A library on FUSE, NFS, 9p or bcachefs that p11scope refused because it did
  not know the file system is now accepted when the kernel shows exactly this
  file in the memory map.
- `inventory --system` stopped naming a program once anything about its
  provider library changed except the content: `touch`, `chmod`, `chown`, a
  hard link added or removed, a copy renamed over it. Its later calls stood in
  gaps without a program, and the gaps said that the process had ended. The
  file is now read again in small steps. With the same content everything goes
  on, and no gap is reported. Calls made while it is read are reported a
  moment later, under the program that made them.
- After a package update during `inventory`, a running program that goes on
  with the old library file lost its name at the next scan. It now keeps it,
  and programs started afterwards are counted with the new file.
- A provider file inside a container could be reported as changed at the end of
  a capture although nothing had changed, because its path was looked up on the
  host. The same happened with `--prearm-module` under `--pid`.
- When the content of a provider library does change during `inventory`, the
  calls made before stay with the old file, the new content is counted as a
  new file, and the calls that belong to neither for certain are in one gap
  that names the program and says that the library file was changed.
- `inventory diff` listed programs as changed that had not changed, because
  another program of the same library had ended or could not be named. Only
  the program whose own record differs is listed now; the totals of a library
  stay in the JSON report but are no longer compared. See
  [KI-37](docs/known-limitations.md#ki-37).
- `scripts/getter-manifest.py` took the first of several functions with the
  same getter name without a word, so the calls of a second provider in the
  program were not counted. It now refuses such a name.
- `inventory -v` gave a number of caller images behind "unidentified use"
  that counted records, not images. The number is gone; the next line lists
  the processes.
- Stopping `inventory --key-operations` when much work was still staged, for
  example after many very short programs or on a busy machine, could take many
  seconds and end with `joint finish settle bound reached` or no message at
  all, and exit status 1. The last results are now worked through without a
  pause, and work that can no longer succeed is given up at once. What could
  not be settled is named in the report, and the exit status is 0.
- With `inventory --key-operations`, some lost calls of a program were
  reported as calls of other programs, and others only as a refusal without a
  number. Both are now listed under the program that made them, with their
  number and the reason; calls that reached no row at all have the new gap
  `calls missing from the key operations`.
- When a recording with `inventory` had to give up its last results at the
  stop, calls that were not worked through by then were missing from the
  mechanisms and the key operations without a word. The same happened, also
  without `--key-operations`, when more calls were waiting at the stop than
  are read in order. Version 0.8.2 has both faults too. Every call is now
  counted when it is read, and those the report cannot tell are one row of the
  same gap: `N calls were read but could not be told when the recording
  ended`. The line `semantic calls:` ends with the calls that are no key
  operation, such as `C_GetFunctionList`, in place of `calls not accepted`.
- `inventory --event-log` with a bare file name such as `events.jsonl`, in a
  directory where an earlier run had left rotated files, lost the event log
  at the first rotation: the run numbered its rotations from 1 again, found
  the name taken and wrote no more events. It now continues the numbers.
- `profile --system` counts the calls of tools that live a fraction of a
  second, from their second run on, also when the provider exports only its
  getter functions. p11scope now reads the function tables that stand in the
  provider file. With `--prearm-module` the first run is counted too. Before,
  only the getter calls were shown. Calls through a table that the provider
  makes while it runs can still be missing, and the report says so. Functions
  known only from the file can be shown without a name; `--manifest` names
  them. See [KI-57](docs/known-limitations.md#ki-57).
- The reports of `profile`, `trace` and `run` now name each library whose calls may
  be missing because its function table was not found or some of its functions
  could not be hooked, such as NSS's `libsoftokn3.so` under `--module-only`.
- Reports now say up to when they counted (`counted_until_ns` in JSON, and in
  the text view when the counting ended at least a second before the report),
  since the report's end time can be seconds after the last reading of the
  counters.
- `run` counts the calls that a short program makes into `p11-kit-proxy.so`
  itself, and into a wrapper such as `pkcs11-spy.so`; before, these calls were
  mostly missing and only the provider behind them was counted. See
  [KI-01](docs/known-limitations.md#ki-01) and
  [KI-02](docs/known-limitations.md#ki-02).
- `inventory --key-operations` no longer splits the key rows of a program that
  runs all the time when a short tool beside it ends before p11scope could
  follow it. The lost calls of the tool are still reported, and they no longer
  end the key tracking of other processes. When hooks that the kernel skipped
  end all key histories, the rows are still split.
- Lost calls of a short tool no longer stop all key tracking for 6 seconds
  (`joint audit made no progress`) when they came right after all key histories
  had ended. Other causes of such a stop remain, for example a call of an
  unknown process that does not end (docs/known-limitations.md).
- Two containers of one image share one provider library, each under its own
  path. When both paths were hooked, calls counted twice (4 reported for 2
  made), `inventory` listed each call at both files, and
  `inventory --key-operations` lost most key details. p11scope now asks the
  kernel whether files with the same bytes are one file, and hooks one file
  once. Its calls are shown under the path that was seen first. Where the
  kernel cannot say, the files are hooked one by one, the report is partial and
  says that a call may be counted at more than one of them. When both paths are
  named in advance and one of them later leads to another file, the report names
  that path; the calls through the other one go on being counted.
- With a provider in a container, the first calls of each new program were
  counted but not tied to that program ("made before a scan identified the
  program"). They now belong to the program that made them.
- A file that changes at the moment it is hooked is no longer hooked by
  mistake: the hook is taken back and the report says that the file changed.
- `inventory` could leave out calls of a program that was already running when it
  loaded its provider: on a small machine with `--prearm-module` 1 of 91 calls
  was shown, the others only as a gap. It is now rare; see
  [KI-58](docs/known-limitations.md#ki-58).
- When the program that used a provider first ended while others still used it,
  their calls in the next moments could be lost (93 of 273 in a test with
  `profile --system`), with one ordinary library file too. The hooks now stay
  while a program that p11scope has already seen uses the file. A new program
  that was not looked at yet can still lose its first calls then.

## [0.8.2] - 2026-12-25

### Added

- The inventory JSON gives two counts that explain the note about a
  library reload that cannot be excluded: `hook_misses`, the runs of the
  mapping and program-change hooks the kernel skipped, and
  `continued_across_misses`, the observations of a load kept across them. Both are in
  `observation.semantic_capture`.
- A profile report whose unresolved rows partly counted nothing gives
  `module_unresolved_counted_slots`, the rows that did count. Names are
  reported as unconfirmed only for those.

- Each counted row of the inventory JSON says through when its count is
  complete (`entries.coverage.until_ns`), and
  `observation.counting_ended_ns` says when the counting ended. The total
  of the ended callers of a provider says it with `until_min_ns` and
  `until_max_ns`. Removing
  the probes comes after that and can take seconds on a large machine;
  calls made meanwhile are not counted. The text says so when it took
  more than a second.

### Changed

- The code is reorganised: far smaller files, and each part of the
  capture keeps its state in one place that the compiler guards. The
  shared library crates that 0.8.1 only carried along are now what the
  observer uses.
- The tested kernel matrix moves from Linux 7.4-rc3 to 7.4.
- Totals are the sum over all providers. A proxy or a wrapper (p11-kit,
  `pkcs11-spy`) keeps all its calls in the total; a call that is passed on
  from one provider to another counts at each, and a report with more than
  one provider says so. The separate "forwarding layer" lines and the
  "Possible forwarding" hint are gone. In JSON `layer_totals.logical` is all
  calls, `forwarding` is zero and `made_by_recorded` is false. Who made each
  call will be shown in a later version.
- `inventory -v` lists the programs that ended next to the running ones,
  and says "at least" for their calls. Without `--key-operations` it says
  that key operations were not recorded and names the option. The coverage
  line says counts are complete since probes attached, not simply complete.
- `--forwarding-module` has no effect any more. It is still accepted, prints
  a note, and will be removed in a later release.
- The closing line `semantic calls:` gives under `joined` only the calls
  that the report counts. Calls that were read but not taken into the
  report were part of that number; they now stand at the end of the line
  as `calls not accepted`.

### Fixed

#### Wrong data

- The last calls of a process could be missing without a word when it ended
  before the counters were read again and its row had already gone into the
  total of the ended processes. Such a row now waits for that reading. If none
  comes within three minutes, or half of the places for callers are taken, it
  goes there at once and later calls are named in a gap.
- As soon as any other provider had a call, all calls of p11-kit-like
  providers left the total: with a local token and a remote one through
  p11-kit it showed about half of the calls. No provider leaves the total now.
- Calls of a process that changed its program shortly after it was found could
  be counted under the program it ran before. The first proof of a process now
  reads its program together with its calls' identity, and counts nothing under
  a name that differs. For a program on a user's own FUSE mount that even root
  cannot read, such as an AppImage, the text of its link is compared instead;
  the inventory and inspect do not show it.
- When the kernel skipped p11scope's hook at a program change, which can
  happen while many programs start at once, no later call was given to its
  program for the rest of the recording. The calls around the skip are now
  counted as lost, and the recording goes on after a new proof.
- **A provider seen while it is still being loaded no longer adds calls
  that never happened.** Its function tables hold provisional numbers
  until the program loader has filled them in. In a program at a fixed
  address, such as Debian's and Ubuntu's Python, a number could fall on a
  function of the program, which was then reported as failing calls of the
  provider. The provider's real calls were lost at the same time when
  several child processes used it in turn. p11scope now works the final
  values out from the file, and reads a table that needs the loader again
  until it is done. A table still unfinished then is a named gap.
- On an overlay with a kernel before 6.8, a short-lived program is named
  instead of `unknown executable`, when the layers of the overlay are
  on one file system (the kernel overlay that Docker and Podman use, not
  `fuse-overlayfs`). With layers on several file systems and no `xino`, or
  for a hard-linked program, the name is not proven and stays unknown.
- In NSS FIPS mode each application call counts once: a provider table
  entry that calls another probed entry of the same provider object
  (the FC_* wrapper calling its C_* implementation) no longer counts
  twice under one canonical name. A nested same-provider call on the
  same thread attributes to the outermost entry the application
  called; calls through different tables or providers still count
  separately.
  The fold is unconditional: a nested same-provider call still
  counts once, at the outermost entry the application called. A
  nested length endpoint under a kindless outer (a
  `C_VerifySignature*` over a sized `C_Verify` inner) now relays
  the inner's approved length scalar to the outer's key row, so
  it completes sized exactly once (the first nested relay source
  whose approved snapshot is accepted fills the row; later fills
  are refused); without a nested inner, or on a relay gap, the
  outer stays unsized, as before.
- `profile` and `run` grow `--count-internal-calls`: provider-internal
  calls (nested same-provider entries, tail-jump continuations) count
  additionally as a separate, labelled per-function count in text
  (`INTERNAL` column) and JSON (per-row `internal_calls`,
  `layer_totals.internal`), never inside application totals. Without
  the option one coverage line names the excluded internal calls.
  Tail-jump wrappers (kryoptic's exported bootstrap symbols, one call
  firing two entry probes with one return) count once as the
  application-called wrapper. The option is refused for `trace` and
  the `inventory` family. Inventory key operations also fold
  same-object nesting, counting once at the outer entry, but the
  inventory family has no separate internal-call count to label.
- A key's history no longer reads as complete after calls were dropped.
- The first call of a program that starts during an inventory capture is
  counted. It usually fetches the function table, and versions 0.7.2 to
  0.8.1 left it out, so **the counts of new programs rise by one**. The
  p11scope counters had it right all along. The gap `unproven setup seed
  excluded` is gone.

#### Missing calls

- **Calls made just before a process runs another program name their
  process.** They were counted without one. The row now carries the caller
  that made them when the exec records prove it, or else the program file.
  They also no longer hold up the calls of other processes, which waited
  two seconds and then lost their mechanisms and results.
- **A program that starts after the capture has started, and is read while
  it still loads its library, is read again at once**, also with `--system`
  and `--cgroup`. It waited for the slow round, up to 40 seconds or more,
  or was never watched, and nothing said so. A program whose mappings
  changed at each of up to 30 looks is a named gap.
- With `inventory`, a program that starts, calls a provider p11scope
  already watches, and exits between two scans is tied to the provider by
  its first call.
- Calls made before a process exits are kept, also when the capture
  stops, and keep their key details when the process ends while they are
  being processed.
- The last calls of a process that ended shortly before the end of an
  inventory capture are counted for it, and so are the calls a process made
  between the last look at it and its start of another program. This also
  holds for a process that ended before a second complete look at it, as
  happens on a busy machine, for one whose provider had to be proven a
  second time, and when many processes end at once. They were
  left out with a gap. Calls are still left out, with their number, when
  records were lost and it is not proven whose they are.
- For a provider that p11scope watches, calls that no row takes are
  normally given with their number, in a gap or as "at least" so many calls
  of an unidentified program. They were dropped without a word when the
  provider was never found in the process, and an unidentified program kept
  the number of its first reading: 44 calls could be told as one. The gap for a process that ended before a scan says how
  many of its calls have no key details, and no longer calls them
  unattributed, as they can be counted in a row.
- On a machine that keeps starting and ending processes, one that ends
  while p11scope adds hooks no longer discards the whole update, which
  could leave every new program without hooks.
- A library that loads between a process's scan and its loader hook is
  looked for again, in every capture scope.
- After a pause that p11scope gave up, libraries the program loads later
  are hooked again.
- Hooks held back because no file descriptor was free are attached once
  one is.
- A scan cut short is done again at the next update, and processes whose
  records are still waiting get their hooks on a busy machine.
- A file rewritten in place into a provider is read again.
- p11scope no longer maps a provider file to identify it, where doing so
  could drop the calls then in flight.
- Functions of a library that loaded while p11scope was closing its
  search for new code are hooked again once the search reopens. What is
  still unhooked when p11scope stops following the process, or when the
  capture ends, is reported as the `live export hook` gap, without a
  missed-call count. See [KI-54](docs/known-limitations.md#ki-54).

#### Crashes, stalls and pauses

- A thread that cannot be created (a process limit) no longer ends the
  run with a panic: the feature that needed it is refused.
- Key tracking no longer asks the filesystem to open a provider a second
  time, which could block on a hung network filesystem.
- A pause no longer leaves the program stopped when a hook wins it, and a
  hook using the pause at any moment no longer ends the capture.
- Under `--pause auto`, a failing pause costs that pause, not the capture.

#### Speed

- Names for programs not seen by a scan are found without holding up the
  capture: the system program directories are indexed in small steps and
  only when they change.
- The set of hooks is rebuilt much less often and in one pass, and a
  scan does not reopen files already found to be no provider. A busy
  machine spends less of the capture in this, at the start, while
  running and at the stop.

#### Reports

- A file that is being appended to while p11scope looks at it, such as a
  log, is no longer reported as a provider file that could not be
  examined. It still is when it is or was a possible provider, or when its
  start could not be judged. A program or library that exports nothing is
  no longer refused either.
- A process that maps memory while its list of mappings is read is
  examined all the same: a torn list is read again, up to eight times,
  before it is reported as a gap.
- On a busy machine a process that ends during a look-up is
  recognised as ending when p11scope itself loses the CPU: the proof
  counts its own CPU time and no longer only the time that passes.
- On a busy machine the record of finished processes no longer fills
  up and reports lost ordering: entries no waiting event can ask about
  are dropped once the kernel queue is known to be empty.
- Processes and provider files that end without a missed call no longer
  leave coverage gaps behind.
- Looking at a provider file in a container no longer adds the note that
  a library reload cannot be excluded: a private or read-only mapping
  p11scope itself makes of a watched file leaves the calls in flight in
  other processes with their load.
- Calls that cannot be tied to a process keep the provider on their row
  where it is known.
- A process that ended after the last scan is reported as ended, and a
  late arrival in a cgroup that reuses a freed internal slot is counted.
- What is lost at the stop is named: a lifecycle drain cut by the time
  limit, and a last publication that failed.
- With `-v`, a discovery step that was unavailable, or a provider that
  could not be examined, says why.
- With `--select-endpoint`, a `run` child that ends during the capture keeps
  the detail of its calls. The end was at times read as the start of another
  program, and with `--pause never` a call to `C_GetFunctionList` made while
  its hooks were being attached also withheld the detail
  (`promotion_caller_changed`).

#### Kernels and filesystems

- Programs running from an overlay or a mounted file are named.
- On an overlay with a kernel before 6.8, `--counter-mode` together with
  `--prearm-module` counts again, in `run` and in `profile --pid`, also with
  `--select-endpoint`. It showed no calls at all.
- Paths that are not UTF-8 are read, and process names that are not
  UTF-8 no longer hide a process.

### Known limitations

- Two containers of one image have two paths to one provider file. When
  p11scope hooks both, calls can count twice, and key details are mostly
  lost. When both run before a `--system` capture starts, the counts are
  right. Also in 0.8.1. See [KI-56](docs/known-limitations.md#ki-56).
- `inventory` call counts still include the calls a provider makes to its
  own functions. `profile`, `trace` and `run` count them apart since this
  release. See [KI-52](docs/known-limitations.md#ki-52).
- `inventory` does not notice that a process started another hard link of
  the program file it was already running.
- `profile --system` can show only the getter calls of a tool that lives a
  fraction of a second, when its provider exports only the getters. The
  report says partial. See [KI-57](docs/known-limitations.md#ki-57).
- `p11scope run` on a heavily overloaded machine still reaches a large,
  fast-growing process tree too slowly; the report names the deferred
  work. See [KI-50](docs/known-limitations.md#ki-50).
- On a busy host, the calls of one very short-lived child process can be
  counted for the provider without naming that process. See
  [KI-51](docs/known-limitations.md#ki-51).
- Rarely, a function table that sits across two memory mappings is missed
  without a gap. See [KI-53](docs/known-limitations.md#ki-53).
- A provider first loaded after per-key tracking starts gets no per-key
  rows in that run ([KI-48](docs/known-limitations.md#ki-48)), and
  Chromium client-certificate captures read PARTIAL although their counts
  are exact ([KI-49](docs/known-limitations.md#ki-49)).
- The [v0.7.2 limits](docs/known-limitations.md#known-limitations-in-072)
  not marked fixed still apply.

### Qualification of this release

The tag identity, hosted CI runs on the tagged commit, toolchain
versions, artifact hashes and the container digest are recorded here
after the tag is published; the release notes carry the draft
[verification record](docs/releases/v0.8.2.md#verification-record).

## [0.8.1] - 2026-12-18

### Added

- `--module-only <provider.so>` (repeatable; `profile`, `trace` and
  `run`) observes exactly the listed provider files and does no
  process scanning. Any process in the capture's scope that maps a
  listed file is observed, including processes started after the
  capture began, under each of `--system`, `--pid` and `--cgroup`. Under `run`
  the listed files are attached before the started command is
  released. A provider that is not listed is not observed and reads
  unknown, never zero; a copy of a listed file at another path or on
  another mount is not covered. The startup line names the mode and
  the report carries `discovery_mode: "module-only"`. It cannot be
  combined with `--module`, `--prearm-module`, `--manifest`,
  `--max-scan-pids` or `--track-short-lived`, and is not available
  on `inventory`, `inspect` or `doctor`. See the
  [operator's guide](docs/usage.md#observing-only-listed-providers-with---module-only).

### Changed

- Busy machines start watching new processes sooner. When one
  update interval runs out of time while setting up processes, the
  rest now continue on the next interval in bounded batches,
  without being scanned again first. Reports name this kind of
  delay with two new skip reasons in place of the earlier
  `discovery unavailable`:
  `tick deep-scan quantum exhausted; the tick's remaining views were deferred to the next tick`
  and
  `tick admission window exhausted; pending new processes were deferred to the next tick`.
- Six internal library crates (process files, work budgets, cgroups,
  held files, kernel probe attachment and file identity) are added
  to the source tree beside the observer, each tested against the
  observer's own code. The shipped binaries do not use them yet, so
  they change no behaviour. CI now compares p11scope with
  pkcs11-check 0.3.5 and requires equal per-function call counts in
  one run; other CI and test fixes ride along invisibly.

### Fixed

- A stuck file read no longer hangs `inventory`. Before, a read that
  never returned (for example on a hung filesystem) kept the run
  waiting with no report until it was killed. Work that stops making
  progress past the deadline is now abandoned after a short grace;
  the run ends with the passes it finished and the gap
  `collection abandoned (wedged worker)`. Slow work that is still
  making progress is not cut off.
- `inventory --system --key-operations` no longer stops attributing
  key operations for the rest of a run. With Firefox client-certificate
  signing and many tabs opening and closing, attribution could get
  stuck and later signs were lost without a gap. It now always
  resumes, or ends the affected window with a counted, named loss.
- `--cgroup` captures with several cgroups no longer pause
  identity sampling of a process for 60 seconds when the cgroups
  share one read budget; the sample continues on the next pass.
- On a busy host, a provider in a process whose first look-up timed
  out could be missed for the whole run with no gap. The process is
  now looked at again on the next pass, and any process that is
  never looked at gets a per-process `maps attribution` gap.
- Calls completed just before stop on a very busy host are no longer
  left out without a gap: the final sweep at stop reports exact only
  when it finishes completely, and otherwise names the missing part
  as a gap with lossy counts. This fixes
  [KI-21](docs/known-limitations.md#ki-21).
- `--provider-info` no longer drops provider, token or mechanism
  facts that could not be read without saying so: each one counts the
  new named gap `info_fact_unavailable`. This fixes
  [KI-23](docs/known-limitations.md#ki-23).
- A short-lived process that started using a provider while
  p11scope was attaching could be counted one call too high: its
  first setup call, which p11scope never counts, was counted. When
  the timing cannot prove whether that single call came before the
  attach, the call is now left out and the counted gap
  `unproven setup seed excluded` names the module (or the number of
  candidate modules when no single one is known). A process that made
  more than one call in that moment is still counted in full and can
  still read one too high; see
  [System-wide captures stay PARTIAL under process churn](docs/known-limitations.md#system-wide-captures-stay-partial-under-process-churn).
- In key-operation tracking, one brief kernel time-limit hit while
  checking a provider's loaded files no longer switches off
  key-operation coverage for the rest of the run: it now counts as a
  gap for that one item and is retried on the next pass. An empty or
  unreadable process memory listing is no longer read as "provider
  not loaded".
- When key-operation coverage is switched off for a run, a stderr
  line `p11scope: semantic coverage failed: domain=<domain> <cause>` now names which
  read failed.
- In `--counter-mode` captures, one lost call no longer freezes the
  whole counter view with the wrong cause `bank_routing`: each lost
  call is counted under its own named cause and the counters keep
  updating. A counter-mode capture on a host with very many possible
  CPUs (about 233 or more) no longer fails to start while it is
  within the memory cap.
- Kernel-side evidence counters no longer miss increments when calls
  run at the same time on several CPUs. A thread that exits in the
  middle of a provider call no longer leaves kernel table rows
  behind (in long runs these could fill up and make later calls
  lose detail); provider-info calls still open at thread exit are
  counted as a gap.
- A provider that is detached and later attached again under a new
  slot no longer leaves its detach-window summary open for the rest
  of the run with too few episodes and a frozen longest gap.
- Providers whose function table is found through a getter call no
  longer read PARTIAL with `discovery unavailable` because the
  memory page holding the table had not been read in yet; p11scope
  now reads those pages in before attaching.
- Six silent wrong outputs:
  - `inspect --system --json` reports the admission scope that was
    actually used instead of always `shared`;
  - `inspect` no longer shows the other overlay layer's digest for a
    file that exists on one side of an overlay copy-up only (it reads
    unknown instead);
  - a context-specific `C_Login` (the re-entered PIN before a
    signature) no longer clears the slot's login state;
  - unreadable `C_FindObjects` results are named as a gap instead of
    dropped, and an asynchronous completion that matches more than
    one pending operation is refused instead of given to the first;
  - aggregated per-function rows no longer merge rows that differ in
    authorization or in the module they belong to;
  - when a stale `--manifest` entry falls back to a scan, its function
    selection no longer points at the wrong functions.
- `p11scope inventory cbom` keeps a v3 profile's declared capture
  scope in the exported CBOM: the JSON `metadata.properties` carry
  `p11scope:scope`, and the concise, verbose and quiet heads name
  the scope instead of `(scope unknown)`. Only the declared enum
  (`pid`/`cgroup`/`system`) is kept. Anything else in the scope
  field, and older or reduced inputs without a scope, still
  export as unknown, so a forged scope can no longer pass as
  provenance.
- Reading provider files is bounded everywhere. Before, opening a
  very large file (for example a sparse one) on the host during a
  `--system` capture made p11scope reserve memory for the whole
  file, so any local user could get the observer killed for lack of
  memory. No file is skipped for its size: large files are checked
  from a bounded prefix, and a file that cannot be checked that way
  is reported under one of five new `learned provider file` skip
  reasons and counted in the new evidence field `learned_proof_gaps`.

### Known limitations

- `p11scope run` on a heavily overloaded machine (in our test, a
  4-CPU virtual machine with 8 CPU-burning processes) attaches to the
  processes of a large, fast-growing process tree too slowly to reach
  all of them in time. The deferred work is named in the report. See
  [KI-50](docs/known-limitations.md#ki-50). Planned fix: 0.8.2.
- On a busy host, the calls of one very short-lived child process
  are occasionally counted for the provider but not attributed to
  that process: the report shows them as unbound use with the reason
  that the caller exited. Seen intermittently in a stress test; also
  in 0.8.0. See [KI-51](docs/known-limitations.md#ki-51).
- Providers that call their own PKCS#11 functions internally are
  counted as extra application calls (NSS FIPS mode counts about
  twice). See [KI-52](docs/known-limitations.md#ki-52).
  Planned fix: 0.8.2.
- Rarely, a provider's function table or interface that sits across
  two adjacent readable memory mappings is missed with no gap naming
  it; also in 0.8.0. See [KI-53](docs/known-limitations.md#ki-53).
  Planned fix: 0.8.2.
- Rarely, when a library loads while p11scope is closing its search
  for new code, some of that library's exported functions stay
  unhooked until the process loads another library or is rescanned.
  It is usually reported as a partial pause, but not always; also in
  0.8.0. See [KI-54](docs/known-limitations.md#ki-54). Planned fix:
  0.8.2.
- A provider first loaded after per-key tracking starts still gets
  no per-key rows in that run. See
  [KI-48](docs/known-limitations.md#ki-48), listed under 0.7.3.
  Still applies in 0.8.1.
- Chromium client-certificate signing captures still report
  `discovery_truncated` and read PARTIAL; some heavily loaded Firefox
  runs do too. Counts stay exact. See
  [KI-49](docs/known-limitations.md#ki-49), listed under 0.7.3.
  Planned fix: 0.9.0.
- The [v0.7.2 limits](docs/known-limitations.md#known-limitations-in-072)
  not fixed above still apply.

### Qualification of this release

The tag identity, hosted CI runs on the tagged commit, toolchain
versions, artifact hashes and the container digest are recorded here
after the tag is published; the release notes carry the draft
[verification record](docs/releases/v0.8.1.md#verification-record).

## [0.8.0] - 2026-12-14

### Changed

- Wrap, unwrap and derive key-operation tallies name the operation key
  the family types: `probably DES3: 23` now reads
  `probably with DES3 wrapping key: 23` on wrap (`unwrapping key` on unwrap,
  `base key` on derive), so the family no longer reads as the
  wrapped key. Text reports only.
- Trace lines print mechanism names from the shared registry for
  every other registered id instead of bare hex (two ids already
  had names; unknown ids stay hex), matching what profile text
  already showed.
- The code is reorganised into smaller modules and files (the first
  move-only split); the reorganisation itself is not meant to change
  behaviour. Test tooling (guard-sweep coverage of the release
  checks) and CI/test fixes ride along invisibly.
- Dependency updates for security advisories: serde_json 1.0.151
  to 1.0.157, rustix 1.1.4 to 1.1.6, pin-project-lite 0.2.17 to
  0.2.19.

### Fixed

- Refresh retries and eviction follow the owning process generation
  across PID reuse: retried scans defer while their owning generation
  can still be reached, and file loss once the owning generation is
  proved to have ended; a reused PID no longer rescues the dead
  generation's work. This fixes the refresh-loss half of
  [KI-20](docs/known-limitations.md#ki-20); the attribution half
  stays open. Past the exit-order bound the run reads PARTIAL
  with a generic discovery skip instead of guessing.
- A deferred provider attach that loses its process generation is
  re-armed and rescanned on the next pass instead of dropped, unless
  the exit already accounts for it (retires
  [KI-42](docs/known-limitations.md#ki-42)).
- Pause/resume keeps exit-order bookkeeping across terminal-batch
  restore, so interim refusals judge against the exits in hand.
- Kernels without time namespaces compare clocks instead of reading
  unknown: absent time-namespace files mean one shared clock origin
  (retires [KI-41](docs/known-limitations.md#ki-41)).
  Unreadable time-namespace files now name the unreadable cause on
  the owned-detail-refusal diagnostic instead of the generic kernel
  message.

### Known limitations

- A provider first loaded after per-key tracking starts still gets
  no per-key rows in that run. See
  [KI-48](docs/known-limitations.md#ki-48). Still applies in 0.8.0.
- Every Chromium client-certificate signing capture still
  reports the gap cause `discovery_truncated` and reads
  PARTIAL, idle or loaded (10/10 idle; 10/10 and 5/5 loaded);
  Firefox runs without `--module` report it in about 1 run
  in 8 under heavy CPU load, not seen idle. The gap is named
  and counts stay exact. See
  [KI-49](docs/known-limitations.md#ki-49). Planned fix: 0.9.0.
- The [v0.7.2 limits](docs/known-limitations.md#known-limitations-in-072)
  not fixed above still apply.

### Qualification of this release

The tag identity, hosted CI runs on the tagged commit, toolchain
versions, artifact hashes and the container digest are recorded here
after the tag is published; the release notes carry the draft
[verification record](docs/releases/v0.8.0.md#verification-record).

## [0.7.3] - 2026-12-06

### Fixed

- `inventory --system --key-operations` without `--module` starts
  per-key tracking on a busy machine. v0.7.2 waited until the
  provider set looked the same for 8 scans, but it compared positions
  in each scan's own list, and those shift whenever other libraries
  are listed first, so the set often never looked stable and tracking often
  did not start in a short run. The check now compares each provider's file
  and content digest and counts per provider: one provider that stayed
  for 8 scans starts tracking while unrelated providers come and go,
  and tracking covers only the providers that stayed, so a short-lived
  provider copy deleted moments later no longer refuses the start.
  (When no provider stays for 8 scans, tracking starts over every
  provider after 40 scans; a copy deleted in that moment can still
  refuse that attempt, and the next scan retries.) While it waits,
  `key tracking: waiting for stable scans N/8 (providers changing:
  +A -D)` goes to stderr, or the dashboard when it is open; a run
  where tracking never starts ends with the reason and what to try.
- The container image (`docker run --pid=host ...`) reads the host's
  kernel build config through `/proc/1/root`, so key tracking starts
  without `-v /boot:/boot:ro`. Before, it refused with a bare
  `semantic_attachment_refused`.
- A refused key-tracking start names its cause: the reason names the
  exact site (for example
  `instance_tracking_unavailable:kernel_config_unreadable` with the
  next step), and the refusal's own detail goes to stderr, or the
  dashboard when it is open, each distinct refusal once per run. A
  provider file that changed before or while attaching no longer
  carries the misleading "cannot load or attach BPF programs at
  all" hint.
- A browser helper that exits while p11scope re-scans memory no longer
  marks the whole capture partial. The report names it under the gap
  "process exited during its memory re-scan", with per-exit evidence
  (process id, start time, executable, calls); exits the run could not
  prove appear as "exit not proven at capture end". The executable is
  shown from a `/proc/<pid>/exe` read taken while the process was
  alive; no process name or command line is ever published.

### Known limitations

- A provider first loaded after per-key tracking starts gets no
  per-key rows in that run. The report names each one it sees on a
  scan under `key tracking pending` (`semantic lane pending` when only
  the ordinary lane started), also when it unloads again before the
  run ends; one loaded and unloaded between two scans is not seen. See
  [KI-48](docs/known-limitations.md#ki-48). Planned fix: 0.8.0.
- Every Chromium signing capture reports the gap cause
  `discovery_truncated` and reads PARTIAL, idle or loaded (10/10
  idle; 10/10 and 5/5 loaded); Firefox runs without `--module`
  report it in about 1 run in 8 under load. The gap is named and
  counts stay exact; the cause is a brief loader-tracking overflow.
  See [KI-49](docs/known-limitations.md#ki-49). Planned fix: 0.8.x.
- The [v0.7.2 limits](docs/known-limitations.md#known-limitations-in-072)
  not fixed above still apply.

### Qualification of this release

The tag identity, hosted CI runs on the tagged commit, toolchain
versions, artifact hashes and the container digest are recorded here
after the tag is published; the release notes carry the draft
[verification record](docs/releases/v0.7.3.md#verification-record).

## [0.7.2] - 2026-12-05

### Added

- Finished `-o` reports survive destination I/O failures: for the
  buffered reports (inventory, diff, CBOM and diagnostics), a
  document-write failure (a full disk, a quota) saves the complete
  in-memory bytes straight to the recovery dir; for every report, a
  sync, handover or rename failure retries the commit once, then
  saves the finished capture there. Streamed profile and metrics
  reports save there only on that commit failure; on a write-time
  failure they fall back to the stdout rescue instead. The recovery
  dir is per-user
  (`/var/tmp/p11scope-recovered-<euid>/`, created `0700`
  owner-only, with the same leaf under `$TMPDIR` and `/tmp` as
  fallbacks), so one user's fallback never blocks another's; when
  the base name is occupied by a foreign object, the save falls
  back to a fresh unique sibling with one warning naming both.
  Files are `0600` `p11scope-<yyyymmddThhmmssZ>-<pid>.<ext>`,
  with one stderr line naming the `-o` error and the saved path;
  the command exits 1 because the requested `-o` does not exist.
  When the recovery save fails too, one stderr line carries both
  errors with `capture lost` and the command exits 1. Before the
  capture, one advisory stderr line warns when the destination
  filesystem holds less than 1 MiB (`may not fit`); the capture
  still starts. Final-name security refusals still keep the temp
  beside the destination without a fallback.

- Creation-site key metadata on `--key-operations` object views
  (section version 6): a successful creation return promotes its own
  observed finite template cells to established with per-field
  `source` (`creation_success` for promoted facts, `query` for
  queried ones; `CKA_TOKEN` still never promotes), and unseen fields
  on truncated, unsupported or partly-read templates — plus
  mismatched or unestablished Edwards/Montgomery curves on created
  keys — name a closed per-field `reason` in JSON with `-v` counts.
  HKDF (`CKK_HKDF`, value lengths 12/48) and Edwards/Montgomery
  (`ec_edwards`/`ec_montgomery` with ed25519/ed448/x25519/x448) keys
  label without a query; versions 1–5 stay frozen.
- Inferred key families and sizes on `--key-operations` rows
  (section version 7): families infer from operation mechanisms in
  native and scan-backed captures, sizes infer from operation lengths with the new
  `--key-sizes` opt-in (needs `--key-operations` and the full feature build,
  off by default; without it operation-length sizes read unknown
  and no length word is acquired, while families and
  creation/token-reported sizes still show). A refused sizes start
  retries the journal without sizes behind a `key sizes unavailable`
  gap instead of voiding key rows, and ECDSA lengths publish the
  size class unless the curve is established. Text gains
  parenthetical tallies plus `-v` per-row lines, CBOM qualification
  counts inferred use without reading inferred facts, and versions
  1–6 stay frozen.
- Provider, token and mechanism facts on inventory runs with the new
  `--provider-info` opt-in (section version 8; standalone, off by
  default; needs `--capture auto` or `native` and the full feature build).
  Observed content decides the output: modules with completed
  `C_GetInfo` evidence gain per-module `provider_info` records and
  one concise provider text line each, `--json` gains the optional
  top-level `provider_observations` section when token rows,
  mechanism rows or provider-information gaps exist, `-v` adds token and
  mechanism lines for the rows present, and CBOM projects
  manufacturer and library version onto library components, token
  rows onto devices and mechanism limits onto algorithms. Token
  serials and labels, session counts, memory sizes and clock
  readings are never captured; without a clean uretprobe-hazard
  safety assessment the run leaves usage entries only with a named
  gap. Versions 1–7 stay frozen.
- Standard post-quantum mechanism ids infer their family on
  `--key-operations` rows: ML-KEM and ML-DSA operations (the
  standard ids served by PQC-capable providers such as kryoptic,
  plus SLH-DSA) label from the mechanism id, while ML-KEM
  encapsulate/decapsulate lengths size the parameter set under
  `--key-sizes` (ML-KEM-768 from a 1088-octet ciphertext, as in
  the Firefox example in the operator's guide). NSS vendor PQC
  ids are covered by the next item.
- NSS vendor post-quantum key exchange on `--key-operations` rows
  (section version 9): key-operation tracking publishes the 53 listed
  vendor mechanism ids across NSS, CloudHSM, YubiHSM and Luna by number (previously withheld), so Firefox
  TLS key creation through `CKM_NSS_ML_KEM_KEY_PAIR_GEN`
  (`0xCE534380`) reaches the tables by number and by name; the NSS
  ML-KEM ids infer the ML-KEM family (the encapsulate/decapsulate
  id also sizes parameter sets from ciphertext lengths, keygen ids
  stay family-only), legacy Kyber keygen infers ML-KEM under its
  own note, and the NSS ECDHE keygen id infers EC. Unknown-key rows
  keep by-number terminal counts per observed mechanism id
  (`mechanisms`, sorted, at most 8 per row, further ids refused
  into the `unknown_mechanism_rows_refused` gap), with `-v`
  per-row lines; mechanism-less terminals keep no entry and row
  counters stay exact. Version 8 is taken by the separate
  provider-information section; versions 1–7 stay frozen.
- The tested kernel matrix moves from Linux 7.4-rc2 to 7.4-rc3.

### Changed

- Inventory JSON contract (JSON-consumer migration note; consumer action needed):
  proven-exited callers now fold out of the snapshot. `callers[]`
  carries only retained (live) incarnations: a caller whose process
  provably exited or exec-retired keeps its row until a published
  presentation has rendered it, then the row leaves `callers[]` and
  its edges and instances leave `edges[]`, `instances[]` and
  `semantic_edges[]`, folding into the new per-module `departed_use`
  aggregate (call counts, mechanism rows in the edge-row shape, summed
  operation keys with their settlement, and named identities up to the
  documented bounds). Inventory consumers that
  enumerate callers, edges or instances must also read `departed_use`:
  pre-fold snapshots keep exited rows in place, post-fold snapshots
  do not. New `budgets` counters (`callers.retired` /
  `retired_with_calls`, `edges.folded` / `folded_entries`,
  `instances.folded`, `departed_use`) account the fold. The event
  stream keeps its shape but its edge and instance keys are a
  superset of the final snapshot (every folded row streamed at least
  once); the missing keys count into `budgets.edges.folded`
  and `budgets.instances.folded`. `inventory diff`, the text views
  and `inventory cbom` (application components, app-to-provider
  joins and mechanism totals rejoin from `departed_use`, with drops,
  saturation and overflow as named unknowns) already consume the
  aggregate. Inventory text names folded departed callers per module:
  a `departed use:` summary row counts the folded callers, entries
  and edges (plus any identities or mechanisms past the row bound),
  and the concise head counts the retired rows behind it
  (`N exited without attributed calls`,
  `N departed callers folded with N calls`).
- Mixed-version inventory diffs are explicit: diffing a pre-fold
  (v0.7.1 or older) inventory against a current one carries a
  `pre_fold_before`/`pre_fold_after` limitation naming the older side
  (a Note in text output) and leaves `departed_use` out of the module
  facet for that comparison, so one exited caller no longer marks
  every other group on the shared module as changed; the folded group
  itself keeps presence `both` with its `departed_use` change.
- Downgrade note: 0.7.1 tools misread 0.7.2 inventories. Its diff
  refuses folded files whose gaps name folded callers, and where it
  parses, folded applications read as added or removed; its CBOM
  omits folded callers. Compare mixed versions with the 0.7.2 diff.
- A CBOM built from a current inventory links fewer
  application-to-mechanism pairs than one from a pre-fold file of
  the same workload: folded pairs are withheld as
  `p11scope:departed_links_withheld`, not joined.
- The machine profile schema leaves the four v0.7.2-new evidence
  fields (`pid_descendant_gaps_admitted`, `member_stop_attached`,
  `member_stop_unattached`, `coverage_retired_slots`) optional, with
  `dependentRequired` binding them all-or-none on profile documents, so
  v0.7.1 profiles and metrics validate against it. Current profile output
  always emits all four; metrics output now shares eight gap/learned
  counts with the profile lane (`pid_descendant_gaps`,
  `pid_descendant_gaps_admitted`, `member_stop_attached`,
  `member_stop_unattached`, `multi_rebuild_gaps`,
  `learned_staged_files`, `learned_event_loss`, `learned_cap_skipped`).
  The reverse breaks both lanes: the v0.7.1 schema rejects 0.7.2
  profiles and metrics (its closed evidence object rejects the four
  newer fields, and its metrics `not` branch fires on the newly
  shared keys).
- Retired counting coverage is disclosed instead of silently
  narrowing the capture (profile and metrics documents): when an
  attached counting slot retires mid-capture (a `run` member exits, a
  scope detaches), the affected records carry a `coverage_retired`
  unobserved window and `evidence.coverage_retired_slots` counts the
  retired slots.
  Run-tree retire windows attribute to the member that actually
  retired. A retire whose every scanned mapper exited or
  provably left the scope discloses nothing unless a process is later
  seen mapping the provider. Each module keeps at most 8 windows;
  a retire after the module's last window closed folds into the last
  one past the cap and counts in the record's `coverage_retired_folded`.
- In inventory documents, recovered scoped activations report as typed
  top-level `notes[]` rows (`activation_deferred`, `activation_unsettled`,
  `member_demoted`, `fold_deferred_oversized`, `coverage_superseded`,
  `refresh_interests_shed`)
  instead of gaps; `notes_suppressed` counts notes dropped past the shared
  `--max-gaps` bound. Notes never count toward PARTIAL.
- In inventory documents, departed native retention is accounted under
  `budgets.native_departed`: `pair_fold_memory_overflow` counts remembered
  witness-pair folds dropped past their bound, with later revivals in the
  affected window filing a disclosed gap instead of re-crediting.
- Runs with `--event-log` add top-level `event_output` to the inventory
  `-o` report and `--json` document: `complete`, `truncated` or `failed`,
  with the lines and bytes shed and the first shed cause. Runs without an
  event log omit the field.
- Doctor text names the answering binary
  (`Binary: <path> (p11scope <version>).`) so a shadowed install is visible.
- Operation counts changed for length-query conventions: `wrap`,
  `encapsulate` and `wrap_authenticated` no longer count a NULL-buffer
  length query as a completed operation. Total API calls and successful
  mechanism-call claims still count both calls.
- JSON-consumer note: in profile and metrics documents, three
  `skipped[].reason` values changed names (`process exited mid-flight`,
  `scan budget exhausted` and `no unique attached loader context`, all
  formerly `discovery unavailable` at their sites). The same vocabulary adds
  ten new values: `capture discovery work ceiling reached; the interval's remaining work was deferred to the next interval`, `table learning reached its 32-module per-capture cap; further provider tables were not learned`, `a learned provider's tables lost their pinned identity; its calls were not observed`, `a learned loader note never joined a planned row; its file is listed unattached`, `a learned note key names more than one live file; the note is listed without file details`, `no live pin remains for a learned note key; the note is listed without file details`, `counting probes were retired mid-capture; calls in the retire window were not observed`, `the pause arm failed before the first epoch; the owned child ran without pause protection`, `the release after a failed pause arm could not be proven; the owned child may have waited stopped` and `the run first-map stop was unavailable; descendants ran without first-map protection`.
  `unobserved_windows` gains the `coverage_retired` reason. Consumers that
  match reason strings or pin the v0.7.1 reason vocabulary must update;
  `discovery unavailable` itself stays for other sites. Pin the 0.7.2
  schema files; do not extend the v0.7.1 enum by hand.
- The `pid_descendant_gaps` text now splits short-lived process gaps
  into seen-after-start and never-seen counts (`N short-lived process gaps (A seen after start, B never seen)`), backed by the
  new `pid_descendant_gaps_admitted`, `member_stop_attached` and
  `member_stop_unattached` evidence keys.
- `inspect --system` now reports refused static entries as skipped,
  while `inspect --pid` still lists them: only the system scope
  applies the strict bind proof.
- The strict function-start proof (export agreement, or an `STT_FUNC`
  definition or `.eh_frame_hdr` FDE start at the offset) is the only
  way in for `profile`, `trace` and `inventory` attaching to a process
  that loaded its provider before the observer started, where no live
  getter return is ever seen and no manifest corroborates the table.
  The same named refusal appears for any stripped provider without
  `.eh_frame_hdr`.
  The closed native-witness `unbound_reasons` vocabulary also gains
  `clocks_incomparable`: a live cookie answer matched, but BPF hook
  stamps and admission stamps may not share a clock, so the observer
  refuses the first binding instead of risking wrong attribution.
- `inventory diff` flags `departed_use` and module-facet changes on
  every application that shares the module: departed aggregates are
  module-level facts, so one app's folded caller marks every SoftHSM
  user as changed.
- `inventory cbom` on an input that predates provider info (v0.7.1 or
  older) counts every qualified established fact under
  `p11scope:established_source_unrecorded` without naming the cause,
  and folded caller pairs report only as
  `p11scope:departed_links_withheld`: a CBOM built from a 0.7.2
  inventory links fewer applications to mechanisms than the same CBOM
  from 0.7.1.

- Key-operations watchdog recovery is now scoped where proof allows:
  a transient audit refusal or an audit no-progress trip on a running
  lane discards the staged calls of the sessions the watchdog proves
  stuck, or, when it cannot tell, of every session with calls in the
  interrupted batch. Those calls are counted under a named `semantic quantum abandoned; lane continues` gap. Sessions outside that batch
  keep staged proof and continue exact. Other sessions in the same
  process can share the stuck session's loss when it left an
  unresolved state-changing call. A seal consumer stalled without
  tripping is parked past its stall with its counted loss under a new
  `joint stuck consumer parked` gap instead of stopping the lane.
  Finish trips, refusals a re-arm cannot dispose (a permanent refusal,
  another step, a lane that cannot re-sync, an unreadable clock), or a
  spent continuation bound still stop tracking; the stop gap names
  the cause. After a counted per-session loss, retained rows stay
  exact beside the line `per-key tracking lost some calls; exact rows continue`;
  only a counts-only section reads `per-key tracking stopped`.
- A key-operations view whose only evidence is per-key loss now
  degrades to partial instead of voiding to unavailable: pending-key
  loss counts one named `outcome_lost` loss per pending key.
- Some calls are slightly slower in rare cases than in v0.7.1;
  optimization is planned.
- Concise coverage text now carries a `discovery retries: ...` row when
  retries were recorded (previously only `-v`, as `dominant retry class`).
- Local glibc builds cap malloc arenas at 2 unless `MALLOC_ARENA_MAX`
  is set; the static musl release build has no arena support and
  ignores it.
- CBOM now classifies `CKM_*_MAC` mechanisms as `mac`; in v0.7.1
  these fell through to the block-cipher family.
- `run --pause never` now stops descendants at first map (intended
  change from v0.7.1).
- The `--version` first line names the build flavour in parentheses
  (`p11scope <semver> (full)`, or what a limited build cannot do),
  so the operator can tell which build they have; scripts must parse
  only the `p11scope <semver>` prefix.
- With `--key-operations`, an overloaded finish now exits 0 with a
  typed cause and counted gaps when calls were observed (v0.7.1
  exited nonzero).
- When the return-value table exhausts, profile and metrics publish
  endpoint-exact rows with `evidence.counter_collection.rv_lower_bound: true`
  (per-return-value counts are a lower bound) and read PARTIAL with a
  counter gap.
- After a `--duration` end, the first Ctrl-C during the post-output
  detach wait is counted and the report's exit code stands (v0.7.1
  exited 128+signal); a further stop still exits 128+signal.
- Metrics captures now disclose short-lived-process loss instead of
  reading silently complete: `metrics --system` and `metrics --cgroup`
  read `PARTIAL` with the `pid_descendant_gaps` cause when any short-lived
  process is missed, and file the one `metrics short-lived scope` gap
  row when any gap went never-observed (all-admitted captures file no
  row: every admitted process was scanned at admission; its pre-admission
  life stays unobserved (PARTIAL)). Profile, trace and owned-run captures
  never file it (they learn with their own rows).

### Fixed

- A planned row a merge omits while pinless no longer forces `PARTIAL`
  when capture end proves nothing was lost: a canonical committed-state
  observation (at live-candidate commit, projection merge, or final
  settle — never from an uncommitted candidate store) recorded the same
  object re-pinned with exactly the same full opened identity recorded
  before the omission (maps key, held-fd identity and content hash,
  compared like-for-like), the file never diverged, and no per-module
  loss surface moved during the omission window, so the row settles to
  a `pin_omission_notes` note (with its window and counts) instead of a
  `skipped` row, and the verdict is unaffected. A re-pin with the same
  device/inode but different bytes, a file touched mid-window, any
  loss-surface movement, and omissions with no pre-omission baseline
  all keep their skip as before.
- The observer caps glibc allocator arenas at startup, so long quiet
  runs no longer grow RSS through unbounded arena creation; the cap
  does nothing on the shipped musl build, which has no arenas.
- A capture under a flood of short-lived processes no longer stops
  counting partway: a scan bracket starved of discovery work drops
  its decoded modules with the failure named (the v0.7.0 contract)
  instead of publishing modules whose identity checks cannot succeed
  and tripping the fail-closed key rejection for the whole capture
  (the v0.7.1 newcomer-flood regression). Brackets starved on other
  budgets still publish with the failure named.
- Atomic report handover now happens at commit, not at creation.
  The live report temp stays creator-owned `0600` for the whole
  capture; the handover decided at creation (`fchown` plus an
  explicit `0600` on the open descriptor) applies just before
  publication, so the future owner gains the file only with the
  finished report and can no longer append bytes the commit checks
  would accept. Event streams keep their at-create handover; all
  ownership and trust refusals are unchanged.
- `p11scope-discover` temp files beside the published output now
  carry fresh randomness per attempt, so a hostile provider sharing
  the directory cannot squat the temp name and block publishing;
  the temp entry is re-checked against the written file (device and
  inode) immediately before the rename, so a swapped entry fails
  closed with the final name untouched.
- Return-value breakdowns now count loss per item: a lost update is
  counted on the affected row, and scope-only losses count as unmatched
  returns instead of being mistaken for a scope-wide fault. When the
  return-value table fills, the breakdown is marked incomplete while
  endpoint totals stay exact.
- A profile/metrics `-o` failure the recovery dir already saved no
  longer also rescues the report to stdout; the stdout rescue now
  fires only as the last resort, after the recovery save failed. The
  saved-fallback line names the actual owner (`mode 0600, readable only by <user>`; `root-only` only for root-owned files).
- `run` captures no longer drop an attached provider when processes turn
  over: the turnover shape did not occur in 100 runs on 6.6 and 20 of 20 on
  6.12 and 7.4-rc2 (7.3.1 was not re-run), and loss in that turnover case is
  disclosed with a gap row.
- A scoped native-owner activation that was deferred or refused for an
  unsettled expected image resolves to a typed `notes[]` row once the same
  caller incarnation commits its owner, instead of leaving the cgroup capture
  PARTIAL; an activation that never recovers stays a loss row.
- Per-key tracking now resumes after an audit void: a voided feed reseeds
  onto a fresh birth with one `joint_reentry_completed` row per recovered
  feed, while the voided window stays counted. Feeds with no fresh proof do
  not resume; stuck-degraded feeds resume once their cooldown is served and
  the session is healthy, without waiting for another void.
- Run-learned provider tables are stricter: heap-resident tables without a
  file offset no longer persist as run authority (loud refusal through the
  unbound row), a rejected entry dependency no longer discards its whole
  module, cross-object getter forwards need verified export agreement
  (strict uncorroborated entries otherwise also accept a proven function
  start), and learning work is charged to the capture work budget; cap, bind
  and ABI losses file named gaps.
- The provider helper runs under a tighter isolated profile: direct
  cross-process memory access and fd theft are denied, as are
  mount-configuration, namespace-creation and non-route-netlink syscalls;
  set-id credentials are refused on the root-drop branch. Helper manifests
  publish through one validated path, discovered interface names stay scoped
  to provider mappings, and diagnostics record fixed text instead of
  addresses.
- Terminal rebind lookups derive their pre-copy-up marker exactly like
  direct binds, and unparseable ELF table counts are zeroed before charging.
- With `--key-operations`, folding an exited caller while a staged disposal
  drains no longer loses rows silently: folds wait for the drain, and
  mid-disposal loss counts as a named gap.
- A failed pause arm no longer leaves the started program stopped: the child
  is released, pause disarms (retrying an unproven removal), and the run
  continues with named `owned pause` and `run first-map stop` gaps;
  fully-paused loader timing no longer files a gap.
- CBOM and coverage output no longer drops mechanism rows without usable ids
  or malformed input rows: they count in unknowns tallies (nonzero-only JSON
  metadata plus the concise coverage line), and profile mechanism names are
  kept in CBOM output.
- Inventory runs preserve an inherited SIGHUP ignore, so captures started
  under `nohup` keep going after logout.
- Key-operation entries still open at stop dispose as counted stop-loss in
  the gap instead of abandoning the finish.
- Retiring the last Joint feed no longer hides proved key-operation
  rows or erases named loss counts: the fold carries the departing
  feed's finite counters and final authority into bounded
  capture-owned evidence, proved rows keep their status on JSON,
  JSONL and text, and the live-feed census decrements. A folded key
  operation keeps its provider/application join through bounded
  folded-instance keys; past the 4096-per-module / 16384 run-wide bounds
  it loses the join in CBOM (`keys_unjoinable`) and reads as an
  unidentified provider in concise text; rows and counts stay exact.
- Folded callers release their semantic binding, accepted-scan
  history and pidfd custody once quiescent, so the semantic budget
  recycles with the caller slots instead of refusing the 4,097th
  admission; a retained sealed gap pins its row until the normal
  finalizer drains it, and late receipts for a folded caller refuse.
- The streaming fold waits for each exiting edge and instance row's
  exact terminal payload instead of folding on a once-carried
  digest: a queued exit revision keeps its row until the FIFO
  carries it, so the event stream never ends with a stale count and
  no loss marker.
- The fold callback scans binder and pair tables once per
  publication instead of once per exited caller, folds at most
  1,024 callers per call with the remainder resuming next pass,
  and stops promptly on stop, keeping every count exact.
- The fold's stop and per-publication credit gate now runs before
  binder clearing, so a re-queued caller keeps its cookie bindings
  and cached attribution until its own fold runs.
- Concise inventory text names every module with folded departed
  callers on its own summary line (exact folded counts, up to three
  folded caller paths, past-the-bound tails), and the empty-view
  absence line no longer prints while folded associations exist.
- `inventory diff` joins folded callers into application groups:
  departed identities with a recorded path define the same group
  their live edge did, so a folded group keeps presence `both`
  with the new `departed_use` change code instead of reading as
  removed against a live snapshot.
- `inventory diff` reads folded inventories whose gaps name folded
  callers: a gap caller link in `c`-label shape keeps its pid, subject
  and reason with the link dropped (counted as `gap_links_dropped`),
  instead of refusing the file as a dangling reference. Module links
  stay strict, and pre-fold files keep the old refusal.
- `inventory cbom` counts a folded caller without an executable
  path once, not once per module it touched.
- The streaming fold re-certifies carried callers every pass: a
  credit-deferred row whose terminal payload changed while its
  revision waited in the FIFO keeps its row until the revision
  lands, instead of folding on stale membership and erasing the
  queued update with its digest.
- Folding a caller keeps a negative-only record of its ticket: late
  rows for a folded image still barrier the bound Joint history
  (same-cookie execs included) instead of disposing as another
  caller's, while healthy unrelated tickets still dispose; past
  4,096 folded tickets both other-caller proofs fail closed.
- Folding the last Joint feed of a capture that exhausted the
  key-row budget keeps the `partial/row_budget_exhausted` status
  instead of clearing to populated while the refusal stands.
- The fold paces its planning scans in stop-checked 64-unit strides
  against the operator's live stop signal, spends one extra credit
  per further member stride past the base rate, and drains released
  pidfd custody through one explicit handoff outside the per-caller
  loop, keeping single-caller folds atomic.
- A saturated folded-ticket index fails closed per domain and
  discharges with that domain's authenticated retirement, so a newly
  bound domain proves healthy tickets again; within a live domain
  the latch stays sticky.
- Fold admission charges each caller's member work before running
  it: a caller that does not fit the remaining credits waits for a
  fresh window, terminal certification and declared-layer matching
  pace against the live stop signal, rows leave the carry as
  decided so an abort keeps its suffix without rebuilding it, and
  released pidfd custody closes through a bounded queue serviced
  one pin per stop check.
- Deferred pidfd closes drain through the terminal path after output
  attempts, one close per further-stop check, with any remainder
  held in the established exit retention instead of closing in the
  teardown drop.
- Fold planning sizes every caller's edges and count-ownership
  summaries once per pass through the shared stop-checked stride and
  reserves the work before mutating, keeping every fold atomic.
- Terminal certification paces the caller-ID copy, the membership
  reads, the identity build with its path scan, and the carry stage
  through the shared stop-checked stride, committing the carry
  wholesale once it is complete; every declared module match costs
  a planning unit even against an empty module table.
- A caller costlier than a whole fold window remains in inventory,
  unfolded, with its evidence kept instead of folding past the
  budget: no window can reserve it, so each pass leaves it carried
  under a counted `fold deferred: caller exceeds one pass's fold budget`
  gap while fitting siblings fold around it. Fold commits
  read every member exactly once from the stop-paced per-pass index,
  matching the admitted cost, which charges one unit per touched
  module's departed identity alongside the member units; each
  identity lands inside that same member traversal, so no separate
  module pass runs uncharged.
- Captures that kept per-key rows but lost the live feed (a
  brief Firefox run, for example) now report `partial` with the
  named `live_joint_feed_absent` reason and show the retained
  rows in text beside a one-line coverage note, instead of
  `unavailable` with no rows. Completions with no mechanism
  name family `unknown` with the `no mechanism` reason.
- High-rate key operations no longer lose records when the tracking
  tables fill: lookups and allocation stay indexed at any occupancy
  in the fixed cells. The documented 4096 bound is unchanged.
- Run-wide unidentified caller images now fold past a 512-image
  retention window into per-exe aggregates with a counted overflow,
  so process churn flattens instead of climbing toward the caller
  budget. Memory still grows slowly on long busy captures; see KI-16.
- Departed tasks are now evicted from enumeration memory every pass,
  so the enumeration set no longer grows across a long capture.
- Repeated copies of the same run gap fold into counted aggregates,
  so gap volume stays flat on long captures while each folded repeat
  keeps its gap name and count.
- Same-thread nested provider calls now bind the outer creation's
  outputs (previously reported unbound):
  a call that starts and ends on one native thread strictly inside
  another open call on the same session (the known instance is the
  NSS softoken EC-keygen pairwise self-test) is classified
  same-thread nested re-entry: the outer creation's outputs still
  bind, while the inner call's terminal reports on the named
  `same_thread_nested` unknown row (object-observations section
  version 9) instead of `unbound`. Cross-thread or otherwise
  unprovable overlap keeps the conservative shape.
- Inventory newcomer counts exclude the uncounted setup seed exactly
  where it is proven: an on-time row whose first recorded entry
  passed through a plan-proven function-table-hook endpoint, whose
  caller spawned after the initial attach with the endpoint already
  live, bases past exactly that one call. Every other first-entry
  shape keeps base 0 (conservative toward retaining observed
  counts), and each rebased seed discloses its window through one
  `demoted count placed` gap recording a count of placements on its
  module.
- A stop landing during capture startup is honored instead of lost or
  fatal: the observer owns its stop signals before the host
  capability probe, so an early SIGINT/SIGTERM exits 1 with the
  startup-interrupt message. That exit 1 replaces the old behavior in
  the probe window — death by signal (exit 130) when the signal was
  not ignored, or a silently lost stop that ran on when SIGINT was
  inherited ignored by a backgrounded launch — and is intended.
- A folded caller whose edge was withheld but whose instances were
  observed now folds the instances' live semantic labels into the
  module's per-label distribution beside the edge's own label, instead
  of folding withheld-only labels with observed mechanisms from
  different sources. Labels and mechanisms always come from the same
  sources now; no bound is raised and overflow keeps its typed
  counters.
- A provider attachment skipped during startup, or on a pass that
  closed additions, is now retried where possible instead of filing a
  permanent gap beside exact counts. Retries stay within the existing
  pass limits and apply only where the attach would hook; cases that
  cannot be retried still report a gap. Startup races no longer leave
  a stale PARTIAL skip, except when an overfull scan pass leaves one.
- Pass markers and periodic totals in the event stream now carry the
  settled losses still awaiting disclosure (`pending_aggregates`),
  so a mid-run stream reads partial like the text coverage line
  instead of a clean zero. The count is additive and settles to zero
  once the final flush discloses the rows.
- Inventory gap subjects name the latest completed pass: the stop-time
  gap subject changed from `processes missed by every scan` to
  `processes missed by the latest scan`, with its reason text updated
  to match. Gap subjects are not a closed vocabulary, but scripts
  matching the old text must update.

### Known limitations

Known issues in 0.7.2 (details in [Known limitations in 0.7.2](docs/known-limitations.md#known-limitations-in-072)):

- [KI-01](docs/known-limitations.md#ki-01): calls into the p11-kit proxy may not be counted on some hosts.
- [KI-02](docs/known-limitations.md#ki-02): a wrapper module loaded at run time can show zero calls.
- [KI-03](docs/known-limitations.md#ki-03): a call can show as still running after a mid-call detach.
- [KI-04](docs/known-limitations.md#ki-04): Firefox client-certificate calls can be missing or incomplete under `run`.
- [KI-05](docs/known-limitations.md#ki-05): mechanism rows can be empty or incomplete.
- [KI-06](docs/known-limitations.md#ki-06): `inventory --system` can undercount a slow, long-running caller.
- [KI-07](docs/known-limitations.md#ki-07): per-caller operation counts need `--key-operations`.
- [KI-08](docs/known-limitations.md#ki-08): browsers started during `inventory --system` can be pid-only or missed.
- [KI-09](docs/known-limitations.md#ki-09): `sudo` and setuid programs cannot gain privilege inside `run`.
- [KI-11](docs/known-limitations.md#ki-11): short-lived Chromium can miss key rows under `--system --key-operations`.
- [KI-12](docs/known-limitations.md#ki-12): heavily threaded callers on a small host can lose events.
- [KI-13](docs/known-limitations.md#ki-13): slow virtual machines can miss overlapping short-lived children.
- [KI-14](docs/known-limitations.md#ki-14): Firefox RSA client-certificate rows can be lost.
- [KI-15](docs/known-limitations.md#ki-15): per-key coverage can stay low after an audit void.
- [KI-16](docs/known-limitations.md#ki-16): inventory memory still grows slowly with process churn.
- [KI-17](docs/known-limitations.md#ki-17): a late-loaded provider can attach late under churn.
- [KI-18](docs/known-limitations.md#ki-18): a key row can be lost when a process exits mid-call.
- [KI-19](docs/known-limitations.md#ki-19): getter-only manifests can show extra skips.
- [KI-20](docs/known-limitations.md#ki-20): a late record can be credited to the wrong process after pid reuse.
- [KI-21](docs/known-limitations.md#ki-21): calls completed just before stop can be missing on a very busy host.
- [KI-22](docs/known-limitations.md#ki-22): counters miss calls made while a probe is being attached.
- [KI-23](docs/known-limitations.md#ki-23): `--provider-info` can drop unreadable facts without naming them.
- [KI-24](docs/known-limitations.md#ki-24): default `run -- chromium` can miss the browser's own provider.
- [KI-25](docs/known-limitations.md#ki-25): a no-module Firefox run sometimes reports a first-use gap for an exited child.
- [KI-26](docs/known-limitations.md#ki-26): a no-delay Chromium run sometimes reports an unreadable post-scan.
- [KI-27](docs/known-limitations.md#ki-27): a folded key operation can lose its provider/application join.
- [KI-28](docs/known-limitations.md#ki-28): with the p11-kit proxy, some `run` captures can show zero calls.
- [KI-30](docs/known-limitations.md#ki-30): a client exit can turn `profile`/`trace` PARTIAL with exact counts.
- [KI-31](docs/known-limitations.md#ki-31): captures under provider-file churn can show zero calls.
- [KI-32](docs/known-limitations.md#ki-32): `departed_callers` can read children+1.
- [KI-33](docs/known-limitations.md#ki-33): `profile`/`trace` under `--cgroup` can show lossy observation gaps.
- [KI-34](docs/known-limitations.md#ki-34): a clean process exit can leave a counted discovery truncation.
- [KI-35](docs/known-limitations.md#ki-35): Firefox without a PKCS#11 module can read PARTIAL under `run`.
- [KI-36](docs/known-limitations.md#ki-36): a stop can drop the last inventory calls without counting them.
- [KI-37](docs/known-limitations.md#ki-37): `inventory diff` marks every user of a module changed when one caller folds.
- [KI-38](docs/known-limitations.md#ki-38): a cgroup capture reads PARTIAL when a process in the cgroup forks.
- [KI-39](docs/known-limitations.md#ki-39): an `inventory --system` run can end PARTIAL when processes exit before discovery finishes.
- [KI-40](docs/known-limitations.md#ki-40): the pin-omission check after a gap does work that grows with the capture and is not charged to the work budget.
- [KI-41](docs/known-limitations.md#ki-41): on kernels without time namespaces, loader-arm slot reuse and native per-caller binding are refused.
- [KI-42](docs/known-limitations.md#ki-42): a deferred loader re-arm that loses its generation files a permanent PARTIAL row.
- [KI-43](docs/known-limitations.md#ki-43): a process whose first scan is refused for changed mappings is never rescanned.
- [KI-44](docs/known-limitations.md#ki-44): a late process that reuses a freed slot is missing from the late-arrival count.
- [KI-45](docs/known-limitations.md#ki-45): `metrics --system` and `metrics --cgroup` read PARTIAL on a busy host.
- [KI-46](docs/known-limitations.md#ki-46): the prearm witness can keep its verdict and withhold the proof under heavy host load.
- [KI-47](docs/known-limitations.md#ki-47): a burst of short-lived processes on a busy host reads PARTIAL with exact counts for observed processes.

Other limits retained from earlier releases include:

- `run` member stops can still surface one `EINTR`.
- Unproven mid-scan exits still file skips while call counts stay exact.
- A mid-load plan rebuild can still lose first calls in its replace window;
  disclosing that window is planned for 0.8.0.
- Stub-pool provider manifests still cover one getter-call order.
- Silent stderr diagnostics in three cases remain planned for 0.9.
- Exact per-call rows above 6,250 key operations/s need the independent
  event reader, now planned for 0.9 (was 0.8.0).
- The live `--key-sizes` sentinel canary covers LP64 only; see the
  assurance limit in the
  [known limitations](docs/known-limitations.md#key-sizes-canary-lp64-only).

### Qualification of this release

The tag identity, hosted CI runs on the tagged commit, toolchain
versions, artifact hashes and the container digest are recorded here
after the tag is published; the release notes carry the draft
[verification record](docs/releases/v0.7.2.md#verification-record).

## [0.7.1] - 2026-11-17

### Added

- Getter-only manifests: a `p11scope-manifest/5` manifest may name just
  a provider's `C_GetFunctionList`, `C_GetInterface` and/or
  `C_GetInterfaceList` by file offset (new optional `getters` field,
  `surfaces: []`), for a program with a statically linked provider that
  `p11scope-discover` cannot load and that exports no PKCS#11 symbol.
  The observer hooks each getter's return, reads the table it hands out
  at run time and counts its calls under standard-layout names marked
  not proven (nothing is decoded); both getters together count
  a call reached through either table once. `scripts/getter-manifest.py`
  writes such a manifest from the program's own symbol table. Manifest
  trust checks are unchanged. Such captures name the window before the
  table attaches (`unprotected_live_windows`) and withhold attribution
  (layout not proved); see known limitations. The manifest's program
  object is also memory-scanned for file-backed tables (the `--module`
  search, without narrowing), so a process that fetched its table
  before the capture is counted too.
- `run` now observes short-lived descendants from their first call.
  With the pause chain armed (the default), a run member is briefly
  stopped the first time it maps an executable file the capture has
  not seen; the observer proves the file, attaches a provider's
  probes, and resumes it before that file's code runs, so even a
  descendant that cold-loads the provider is caught. Each distinct
  file costs one short stop for its first mapper (a hold that cannot
  attach within 1 s resumes the member and files the learned
  first-use gap row); a job-control shell in the run tree can see
  its child briefly stopped. Later mappers of a learned provider
  file attach by file identity. Measured: ten sequential SoftHSM
  workers observe 60 of 60 calls in 5 of 5 runs (0 before), and the
  pkcs11-check smoke suite under plain `run` reaches call recall
  1.0 (0.81 before). With `--pause never` (or when the kernel
  refuses the stop object) the first mapper's own early calls can
  still be missed and stay a named gap. If the observer dies, a
  small watchdog outside the run cgroup resumes stopped members
  (see known limitations).
- Detailed reports name each module's first complete attach instant:
  the new additive `evidence.discovery[].first_attached_at_ns` keeps
  the earliest attach stamp per endpoint across replaced probes (the
  existing `attached_at_ns` follows the current slots, so a probe
  replaced mid-capture moves it later), with per-endpoint
  `first_attach_points` showing each endpoint's window. Calls after
  it are observed unless another disclosed window says otherwise,
  except while probes are being swapped mid-load: a probe replaced
  mid-capture is briefly detached and reattached, and calls in that
  moment can be missed without a disclosed window (a known issue;
  a gapless replacement is planned for 0.8.0).
- Function rows that stay `unknown` now say why: every `functions[]`
  row whose names never resolved carries `unnamed_reasons`, sorted
  tokens from a closed vocabulary — `heuristic_table` (a scan-decoded
  table with no interface linkage, live return, manifest or export
  proof) or `selection_without_standard_proof` (a manifest table no
  exact v3 query proved). The key appears only on unknown rows, never
  null or empty; a proven name displaces both the label and its
  reasons, which survive plan rebuilds, slot reclaim and prune. The
  disclosure is additive (no new schema revision); consumers still
  accept its absence, since v3 documents written before 0.7.1 never
  carry it.
- Skipped discovery views now explain their retries: reports carry
  `discovery_retry_classes`, the per-class retry breakdown behind the
  generic `skipped` rows (`process-ended`, `maps-snapshot`,
  `object-missing`, `process-view`, `stale-view`, `other`), and
  verbose text names the dominant class beside the listing. The key
  appears only when a view was skipped and folded into the noise
  accumulator, never null, and never feeds verdicts by itself.

### Fixed

- A `--pid` capture whose target ends no longer reports a phantom
  `static probe coverage gap incomplete` when a probe it attached was
  later also claimed by another discovered module (for example a
  getter-only manifest's getter probe once the dlopened library's
  tables are scanned): the probe itself never changed, so its exit
  retirement is proven like any other.
- A call set aside just before a tracking interruption no longer stops
  per-key tracking: its observed call and return stay counted as a
  plain row without key identity, one named gap reports the lost
  per-key detail, and tracking continues.
- A call whose retained journal original can no longer be certified
  at its claim step (a replayed or duplicate row, an original removed
  by an image taint, or a tainted original still present) can now
  degrade instead of always ending per-key tracking, but only within
  strict limits. Per-key tracking continues only when all of the
  following hold: the call is a key use, an operation that neither
  creates, destroys nor rebinds objects, or an attribute read; its
  own observed return is success, a partial attribute result or an
  ordinary failure (a handle or session error, a pending return or
  a general or device error does not qualify); and its exact original is
  still unclaimed. The original is then disposed with the call. Every other
  case keeps the earlier fail-closed path where the next seal ends
  per-key tracking for that image with the named `claim_unmatched`
  gap: every other function (create, copy, generate, generate-pair,
  derive, unwrap, destroy, find including C_FindObjectsInit and
  C_FindObjectsFinal, set-attributes, key encapsulation and
  decapsulation, C_Initialize, and the session/login/finalize
  lifecycle), and an original that is already claimed or converted,
  carries a staged give-up, is reserved for plain counting, or has a
  bookkeeping disagreement. The degraded call itself stays a plain
  row with one counted gap that names its caller, and the gap names a
  void only when that exact original was recorded wiped by one. If
  the caller already had calls waiting for a seal, its feed falls
  back and names a second `joint_fallback_stashed_admission` gap.
- System and cgroup captures no longer file a `pid_descendant_gaps`
  gap for a tracked process that exits but lingers unreaped: a
  still-listed whole-group zombie (`Z` with no live threads) is the
  same ended generation, not a newcomer (was: re-marked on the next
  tick, then a prune gap at reap). A zombie leader with live workers
  still arrives as a newcomer: its calls are tracked when exactly one
  worker is alive, and with more than one live worker the process is
  counted as one named gap.
- Exits of pre-existing kernel threads in `discover_plan` captures no
  longer file a `pid_descendant_gaps` gap when they land before the
  first live-tick walk: initial discovery already listed them, so
  their exits are proved like walk-listed ones (was: unproved until
  first listed, one gap each).
- Captures no longer report a lossy observation when a process that
  used the provider exits while discovery is arming or hooking it: a
  thread group that has exited, or whose every thread is a zombie or
  already inside the kernel's exit path, can never call or load again,
  so its failed loader arm, missing loader context, or changed
  generation is the process ending, not a gap (was: an unbound
  `loader_discovery` context plus "discovery unavailable" skips). A
  refused memory scan, or a pin refused on the process's namespace,
  root or mappings, is excused only when the group was already in that
  state when its scan started. A process that was running at scan start
  and exits mid-scan keeps other refusals as gaps, but a memory-scan
  refusal that names the exit itself is counted quietly once the exit
  is proven (a held pidfd, a final exit, or `kill` answering `ESRCH`);
  unproven exits stay loud. Capture-wide budget stops, handle-budget
  waits and other skips always stay, and the same failures on a live
  process stay named gaps. A tick that
  stops only to finish cleaning up such ended processes no longer files
  a postponement gap either, and a tick deep-scan deferral is withdrawn
  at capture end once every deferred process was rescanned (it stays
  when any rescan is still owed, or when a rescan ran only after the
  process began exiting and excused a refusal).
- Kernel file-open learning under `--system` no longer reports lost
  learning on a healthy busy host: the group uses an unlimited kernel
  queue with an 8 MiB user-space backlog bound, the stop tail is
  decided from the measured queued-event count on both 24- and 32-byte
  kernels, FIFO opens and read errors no longer stall the drain, and
  negative-file ignore marks expire every 30 s. Any real overflow,
  parse or read loss is counted and attributed to its source.
- Provider objects are examined without a fixed object-size gate:
  large mapped providers are read through bounded progress windows
  instead of being refused by size, while crafted ELF header tables or
  spans beyond the window are refused with named gaps. A starved scan
  bracket keeps its already decoded modules and refused rows and names
  the ceiling plainly.
- `inventory --system --manifest` captures no longer starve late
  providers at thousands of endpoints. Library-handle pins for every
  lane now go through one bounded capture-owned table (1,000
  concurrent files) with a single acquire step, and count manifests
  reserve their rows before member scans; waits and refusals are
  named, one-shot runs name the terminal wait, and deferred learned
  candidates stay retryable.
- Per-key tracking re-arms after a transient refusal at the audit
  step, whether it strikes while a batch is being checked or right
  after, instead of stopping for the rest of the run. Re-arms are
  limited to 32 per rolling 2 minutes; a refusal at another step or
  past the limit still stops the lane, and the stop gap names the step
  and reason. Verbose output names the audit check and refusal code.
- Process generations are tracked apart more reliably: fork events
  carry the kernel timestamp, exit ties drop immediately with a
  counted outcome, a full exit-tap queue keeps the newest tap for a
  reused PID, and unmatched exits at the terminal drain drop counted
  instead of stalling it. Session numbering and retired-session
  labels survive a leader exit, a reopened handle prints its fresh
  label, and rows left by late events on exited processes are reaped.
- `--module` matching now checks every recorded path of a module and
  tolerates a ` (deleted)` suffix, so a replaced provider admitted
  from its still-mapped copy is not reported unmatched. An input that
  matches no mapped file is named in text and JSON
  (`unmatched_modules`) while the capture still exits 0, and a
  repeated `--system` is refused as a usage error.
- A pre-armed module no longer silently loses its attach instant
  when a named `--pid` original ends: when the retirement of an
  ended process deactivates a pre-arm declared slot that shares its
  attach group, the slot's real attach stamp is kept, so the module
  keeps its `attached_at_ns` and unobserved windows (was: null with
  no windows and no gap). Only the ended original's disturbed
  groups retire; kept slots outside them stay linked and active.
- A stale ingest no longer refuses a whole claim scan: an admission
  collected in a newer quantum than the supplied ingest, one
  without a collected origin, or one from another native domain is
  retained as a plain row with one counted caller-named gap, and
  the lane keeps capturing. The retained plain-row gap is counted
  whether or not any feed has entered per-key tracking yet.
- An owned `run` now finishes its initial arming and endpoint
  selection before the `p11scope: capturing: ` line (like `--pid`),
  so a child that waits for that line is counted from its first
  call with no post-ready window — including the counter
  `--select-endpoint` detail window, whose selection-time read used
  to happen only after the child was released. A child that calls
  without waiting can still leave early calls outside the window.
- Small output wording fixes: a CBOM conversion of a profile report
  without a scope note no longer doubles the scope word, the gap
  for a scan pid that exited before admission loses its doubled
  prefix and stale advice, the seal line follows the sealed lane,
  and the forwarding-layer closure line reads as a conditional.
- Calls through a stub-pool provider's versioned getters are no
  longer missed: the offline helper now mints the interface
  enumeration before the legacy table, so the manifest records the
  first-mint v3 slots (`C_GetInterfaceList`/`C_GetInterface`) that a
  workload's first getter call uses (was: mint 0 spent on the legacy
  table, first-mint v3 calls unattached). Static providers return the
  same tables whatever the order, so their manifests are unchanged.
  The reverse order stays a disclosed trade-off; see known limitations.
- Per-key rows survive provider load/unload churn: a module that
  leaves and returns keeps its key rows — module identity follows the
  verified file across pins, a returning exact table reoccupies its
  retired slots, and retired semantic and count-only generations are
  kept per key so a returning target revives with its history (was: a
  returning module could lose its key rows or file a migration gap).
- Slot reuse on repeated provider loads now keys on exact file
  identity, so churn on a busy host ends partially covered less
  often: a returning provider reoccupies its own retired slots
  one-to-one, in-place reuses never count against the capacity
  omission, and a new module that does not fit is omitted instead of
  displacing attached endpoints.
- The coverage line counts distinct files: a module with two records
  (an omission or refusal beside a capacity lowering) counts once, as
  not watched when either record refuses it (was: counted twice, once
  per record). The gaps listing still shows every record verbatim.
- On a busy host, the pre-arm witness no longer freezes draining
  exits and execs as `Pending` at deactivate time: their completions
  drain after the freeze (1 s bound, verdict-neutral), so a capture
  with no provider activity in the window no longer keeps a spurious
  pre-attach window. Each watched file's finalize verdict also prints
  on the diagnostics channel, telling a voided witness from a later
  proof failure.
- A process that exits in the middle of a scan no longer files a loud
  memory-scan refusal when its exit is proven: the refusal is counted
  quietly in the noise counters instead of appearing as a skip. Proof
  is strict — the held pidfd reports the group gone, the leader and
  every member are past user mode, or `kill` answers `ESRCH` — and
  anything else stays loud: a reused pid, an exec, live members, an
  unresolvable member walk, mapping changes, empty snapshots and every
  budget stop.
- Processes that exit while p11scope scans them no longer mark the
  capture partial: a large process shutting down mid-scan (for example
  Firefox or Thunderbird exiting) is re-checked once within a short
  shared wait, and only reported when it is still running afterwards.
  Genuinely live processes still report at once and never wait.
- Exits are named only on a proven whole-group proof: snapshots call
  a process exited only when its entire thread group is shown gone —
  members pinned through held task directories and re-validated, in
  TGID scope, with a final thread census closing the proof — so a
  recycled pid, a non-leader exec or a half-exited group is never
  mistaken for an exit. Memory failures stay loud until that proof
  lands, memory-open failures take the exited-scan path with a fresh
  proof instead of latching their verdict, exits the pin cannot see
  are named through emptied maps and zero-byte snapshots, and unproven
  exits and partial snapshots fail closed.
- On pre-6.8 kernels with overlayfs, a scan that arrives mid-run no
  longer splits a staged provider into a second pinned object: the
  scan pin merges into the kept pre-arm object when the pin-time
  self-mapping proof names the same file, so attached slots stay put
  instead of retiring and re-attaching about a second later while
  short-lived workers keep calling (was: exact-accounting failures
  with a replace witness on 6.6). Anything the proof does not cover
  keeps the split behavior.

### Changed

- Cgroup inventory passes reuse file-derived facts from the previous
  pass, keyed and pinned by file identity and change time: an
  unchanged large object is read once instead of every pass, changed
  files are re-read, and the single 64 MiB attempted-read window is
  shared across the pass.
- Inventory attach work continues on service ticks between passes (up
  to 64 Singles or 1,024 Multi entries per 10 ms) and the Multi pass
  bound rises to 32,768 entries, so large providers attach within a
  run. A stop, `--duration` deadline or cancelled collection prevents
  new extends, and the post-report Singles detach wait is stated as an
  upper bound.
- The deep-scan cap now counts user processes only for both inventory
  and profile/trace discovery, so kernel threads no longer push a host
  over it. `inventory --cgroup` pins at most 128 members per
  transaction, deep-scans 32 by default, and names a clamp gap when a
  larger cgroup exceeds one transaction.
- The default stderr no longer prints the routine instant cleanup
  receipt (`p11scope: cleanup completed, N/N links released, 0 s`);
  slow, partial or uncertain receipts and receipts after cleanup
  narrative still print, and `-v` or
  `P11SCOPE_CAPTURE_DIAGNOSTICS=1` restore every line.
- `doctor` recognizes Podman containers (`/run/.containerenv`),
  reports a capability set covered by `CAP_SYS_ADMIN` as sufficient,
  marks loader rows not applicable without `--pid`, and names the
  extra `DAC_OVERRIDE`, `CHOWN` and `FOWNER` grants needed for `-o`
  into a host-owned mount. A proven user namespace is named as the
  refusal cause instead of suggesting setcap or container grants.
- `--output-owner UID[:GID]` is now accepted by `-o` for root: it
  trusts an output directory owned by UID and hands the report to
  UID:GID (GID defaults to UID), for a container bind mount owned by
  the host user. Without the flag the existing untrusted-owner
  refusal is unchanged.
- Concise text output groups identical proxy-closure refusals once,
  counts operator exclusions in the empty heading and coverage,
  singularizes one-file headers, names module content in diff
  top-changed rows, words folded kernel-thread notes as examinations,
  and recommends `--manifest` only when observed calls could use one.
  `run` no longer promises a report when view opening degrades.
- `-v` captures print one `p11scope: memory {json}` line every 60 s
  and at the end, with per-structure sizes; reports stay
  byte-identical. The trace failing-caller roll-up keeps at most 4,096
  callers and folds the rest into a counted `(other callers)` row with
  an evidence gap.
- Capture diagnostics receipt each linked dynamic-export attach:
  `p11scope: dynamic export attached file_offset=0x… abi=…` prints for
  committed attaches, generation-lost-but-linked attaches and
  idempotent re-attaches alike (diagnostics only: `-v` or
  `P11SCOPE_CAPTURE_DIAGNOSTICS=1`). The line carries no identity —
  offset plus ABI cannot name a process, path or proof.

### Known limitations

- Getter-only manifests: a table found only through its getter
  attaches after the getter returned it, so the report always names
  that window and stays `PARTIAL`; names are not layout-proved (no
  mechanism decoding); a process that fetched a run-time-built table
  before the capture started is not counted, and is named when it never
  calls a hooked getter; under `--system`/`--cgroup` the program's exit
  reattaches its getter probes and names that short window.
  `inventory --manifest` refuses a manifest that names getters
  (inventory never hooks one); under `metrics`, a `C_GetInterface`
  getter is not hooked (a named gap), so calls reached only through
  its table are not counted.
- On a busy host, a long `inventory --system --key-operations`
  capture can stop recording key operations partway through; the
  report stays PARTIAL with exact counts and no lost calls. Since
  0.7.1 the lane continues past a transient interruption at the
  audit step, while a batch of calls is being checked or right after
  (up to 32 interruptions per rolling 2 minutes, named once with
  a count):
  processes already running keep exact call counts but lose
  per-key rows for the rest of the run, while processes started
  later are tracked. Refusals at other steps still stop the lane,
  with the step and the reason named. Rerun the capture when coverage
  matters.
- The v0.7.0 limits not fixed above still apply, including the
  late-provider admission delay under steady churn (newcomer-priority
  scheduling remains planned for 0.8.0), silent stderr diagnostics in
  three cases (different-user terminal, an extremely low open-files
  limit, a very slow reader), exact per-call rows above 6,250 key
  operations/s (the independent event reader remains planned for
  0.8.0), and a bound on RSS growth during very long system-wide
  captures (also planned for 0.8.0).
- `run` member stops interrupt the whole thread group briefly, so a
  blocking call without restart semantics (such as `epoll_wait` or a
  socket read under `SO_RCVTIMEO`) may return `EINTR` once after the
  resume. If the observer is killed, the run watchdog resumes stopped
  members; only a kill that takes the observer and the watchdog
  together, or a FUSE-backed provider whose server is itself a
  stopped member, can leave one stopped — recover with `kill -9` of
  the observer, or `SIGCONT` to the member. A suspended (Ctrl-Z)
  observer is not dead: a held member stays stopped until the
  observer runs again.
- On a busy host, a system-wide capture can still report a few skips
  when short-lived processes exit in the middle of a scan and the exit
  cannot be proven; when the provider is already attached, call counts
  stay exact and nothing is lost — the report still reads `PARTIAL`
  because those scans never completed. Exits the observer proves are
  counted quietly instead of filed as skips.
- A mid-load plan rebuild can lose first calls in its replace window:
  when a new worker's view arrives while the attach plan is still
  loading, the rebuilt plan replaces every probe (detach, then
  reattach; 33–59 ms measured), and calls entering in that window are
  lost without a disclosed gap row — the report carries only the
  replace evidence. The run-tree learned-provider cells (including
  short-lived descendants) trip this intermittently; rerunning the
  capture usually lands a clean run. Timing the interval and disclosing
  the window is planned for 0.8.0.
- On several kernels (seen on 6.6 and 7.3.1), `p11scope run` with many
  short-lived child processes can rarely (about 1 in 15–30 runs in our
  tests) miss a few seconds of calls without a gap row; a fix is
  planned for 0.8.0.
- Stub-pool provider manifests cover one getter-call order: since
  0.7.1 the manifest records the first-mint v3 slots
  (`C_GetInterfaceList`/`C_GetInterface`) because every measured
  p11-kit workload calls a v3 getter first. A workload that calls
  `C_GetFunctionList` first instead spends its first pool mint on the
  legacy table, so its second-table v3-only calls land on unrecorded
  stubs and stay unattached. Static providers are unaffected.

## [0.7.0] - 2026-11-13

### Added

- Kernel file-open learning under `--system` (`profile`/`trace`):
  providers loaded by one-shot tools are learned generically (any
  vendor, any path), listed with the program that first loaded them,
  and attached so later runs in the same capture are caught; the first
  use stays a named gap (`first_loaded_by`, `learned_*` evidence,
  `learned provider file` rows).
- `inventory --event-log -` streams the versioned JSONL event lines to
  stdout (same schema, never interleaved; the text summary moves to
  stderr), and `--event-interval <dur>` adds periodic `totals`
  snapshots to file and stdout streams alike.
- The observer image is published as `ghcr.io/mingulov/p11scope:<version>`
  on releases (see `RELEASING.md` step 7.4), built from the verified
  release tarball with licenses, notices and `RELEASE.json` inside, for
  one-host Docker use and the Kubernetes DaemonSet. Its
  entrypoint is now `p11scope`, so plain `docker run IMAGE <p11scope args>`
  reaches the observer; this changes behaviour for `docker run IMAGE`
  with in-cluster entry-script arguments (address the entry script by
  explicit name instead).
- Callers running under an interpreter carry an app label beside it:
  `python3 [backup.py]`, `java [app.jar]`.
- Callers show their launcher chain: one hop (`from backup.sh`) by
  default, up to four in `-v` and JSON (`launched_by`).
- Linux 7.4-rc2 joins the tested kernel matrix.
- A forwarding layer's whole table set is watched when the probe
  budget allows, so calls through pre-attach tables count and the
  layer's own calls separate from application calls.
- A container copy-up attributes both sides of the file: the witness-proven
  pre-copy-up lower file gets its own module row carrying
  `"layer": "pre_copy_up"` in JSON (`(file before copy-up)` in verbose
  text), so stale-mapping calls count on the lower edge.
- Failed calls explain themselves per caller: the trace tail carries
  a `CALLER ERROR REASONS` section naming each failing
  caller-and-function pair with its return codes and counts, and
  profile output explains per-function failures with CKR names.
- `p11scope inventory cbom input.json -o out.cdx.json` converts a
  saved inventory or profile report offline to a CycloneDX 1.6 bill
  of materials; it reads only the published JSON and captures
  nothing new.
- Short-lived tracking (`--track-short-lived`) now covers trace,
  metrics, pid and run captures, including the owned tree under
  `run`.
- Every `mechanisms[]` and `cgroups[].mechanisms[]` JSON row carries
  `name`: the `CKM_*` name when the id is a known standard or listed
  vendor mechanism, else null, never guessed.
- A documented least-privilege container recipe (no `--privileged`,
  no `CAP_SYS_ADMIN`): `--cap-drop ALL` plus `BPF`, `PERFMON`,
  `CHECKPOINT_RESTORE`, `SYS_PTRACE` and `DAC_READ_SEARCH` under the
  Docker default seccomp profile (Docker 24+) or the Kubernetes
  `RuntimeDefault` profile captures exactly like the shipped set,
  with `deploy/seccomp-p11scope.json` (vendored Docker default plus
  one `bpf()` allow) for older engines, custom daemon defaults and
  Kubernetes `Localhost` profiles. The shipped `SYS_ADMIN` default is
  unchanged.
- AppArmor-enforcing hosts get `deploy/apparmor-p11scope` (the Docker
  default profile plus one `ptrace (read, trace) peer=unconfined`
  rule), which captures the least-privilege matrix exactly without
  `apparmor=unconfined`; SELinux-enforcing hosts need no extra flag
  (`--pid=host` containers run as `spc_t`, zero AVCs; full-multiset
  exactness shown on the reference host 8/8 plus the Fedora five-cap
  twin, Fedora system-shipped 7/8 with one noise-only surplus leg),
  and Pod Security Admission keeps demanding the `privileged`
  level for both capability sets (measured denials name hostPID, the
  capabilities and the hostPath volume).
- Pid-scope captures name the program after an exec: when a `profile
  --pid` or `metrics --pid` target execs another program during the
  capture, the report keeps the attach-time program in
  `capture.caller.exe` and discloses the end-of-capture program in
  the new `capture.caller.exec_to_exe` field, and the text output
  names both programs. A transition is claimed only when the
  executable file identity changed between the two reads through one
  held descriptor (a rename or unlink alone claims nothing), and
  nothing is claimed when the end read cannot be tied to the target.
- A browser started after a background PKCS#11 process now gets
  per-key tracking: when its exact image binds within a bounded
  grace, its shed-taint lifts and tracking starts above the
  unattributed pre-bind calls. Images with a genuine contradiction,
  or proven only by another exec of the same process, stay refused.
- Per-key tracking now rules out LTO kernels on hosts without
  `/boot/config-*`: the check reads the running kernel's own
  `/proc/config.gz` first, then the boot file, then the modules
  tree's `.config` (only with a release proof). Arch and NixOS hosts
  are covered; a kernel whose LTO status cannot be verified still
  refuses. (New dependency: `flate2` for gzip decoding.)
- `inventory --system --key-operations` without `--manifest` shows
  per-key rows once the scan seal seats: longer captures seal with no
  flag, and `--cgroup` captures attempt the seal. Short runs that end
  first carry a `key operations unavailable` gap naming the seal state
  instead of the misleading `needs --manifest` line.
- Quiet Docker and `--cgroup` captures no longer report PARTIAL when
  post-ready completion attached only publication hooks: the window
  files a gap only when counting coverage was added. Scan-only
  captures with layout evidence now read COMPLETE instead of PARTIAL.
- Text output prints full provider paths with their container origins
  in ASCII-only text, so large-host inventories name the exact file;
  narrow cells keep the provider name visible.
- Verified linker-interposition forwards keep the standard-layout
  proof: a getter slot forwarded into another object stays count-only
  itself while own-object slots publish their mechanism names, so
  p11-kit-proxy interposition no longer refuses the whole table.
- File learning under `--system` marks through shadowing mounts and
  file binds, so providers under an overlay or a bind-mounted file are
  learned; automount triggers and device binds are skipped, and the
  mark pass is bounded so a hung mount cannot stall the capture.
- Discovery runs faster at scale: a lazily built raw-key index and
  by-ID pin lookup join more calls (scale cell: 14 of 16 passes vs
  12 of 14, 31% more joined calls), and cheaper bind (about 4x) and
  projection (about 2x) steps cut per-call cost.
- System-wide captures examine up to 1,024 user processes in detail
  (was 256), sharing one examination per exact library set, with a
  counted gap naming what was not examined; kernel threads never
  consume slots.
- Captures no longer hit the file-descriptor wall: the soft limit is
  raised at startup with a fixed reserve held back, and the reserve is
  sampled once per tick, failing open.
- Library-handle pressure waits and retries instead of dropping work
  (one scan pin per physical file, deferred handles retried first).
- Live discovery looks only at user processes, so kernel threads no
  longer cause "new processes pending" skips on busy hosts.

### Changed

- Detailed per-call capture now plans 2,112 attach slots (was 512), so a
  busy desktop watches every provider — including Firefox's `libsoftokn3.so`
  and `p11-kit-trust.so` — instead of refusing them for slots. The wider
  profile costs about 5.7 MiB more locked kernel memory at 12 CPUs (about
  7.5 MB of per-CPU counters in all). `--no-default-features` still builds
  the 512-slot comparison profile. Counter modes ship in the wide build
  on their fixed bank geometry, and the production journal ships at the
  wide Detailed geometry.
- Retired attach slots are reused once their occupant is gone and its
  counts are final: a provider that leaves and returns reoccupies its own
  slots, so process churn no longer burns the lifetime budget. A provider
  that still does not fit whole attaches its most important functions with
  a named `(provider_partial)` gap instead of being refused whole, small
  providers decide first within their class, and whole capacity refusals
  are named in the default output, not just `-v`.
- The lifetime identity budget is **262,144 tickets per capture** (was
  16,384): system-wide captures on busy hosts stay sighted for hours
  instead of minutes (about 3.6 hours at 20 new processes/s). Tickets
  are still never reused; a spent budget is still disclosed with counts
  on every surface (`identity_budget_exhausted`, `identity_unavailable`).
  Packing trade-off: the identity cookie now packs 262,144-valued tickets
  with 44-bit incarnations (was 16,384-valued tickets with 48-bit
  incarnations); 2^44 incarnations per ticket is not reachable in practice.
- The semantic-state key budget is **262,144 keys per capture** (was
  16,384): churn-heavy nodes keep per-pod attribution (a kind churn
  cell admitted only 98 of 451 pods before). Live-state keys (open
  sessions, active ops, find state, per-process pseudonym counters)
  are returned to the budget where their entries are removed, so
  short-lived churn cannot spend it; report rows stay kept and stay
  counted. The enforced limit is now named in the report itself
  (`evidence.semantic_key_budget` in JSON, the spent budget beside
  the verbose session-tracking gaps), and refusals still count in
  `semantic_state_drops`.
- The default EVENTS ring is 32 MiB (was 4 MiB) for `profile`, `trace`
  and `run` in profile and trace modes, and the key-operations (Joint)
  lane's ring is 32 MiB (was 16 MiB). `--mode metrics` (with or without
  `--counter-mode`) writes no per-call records and keeps 4 MiB. The 4 MiB ring held about 21 ms of records at the fastest
  measured call rate and could overflow during a short drain gap on a
  fast host; 32 MiB holds about 170 ms there and about 470 ms at 190,000
  calls/s. It costs about 29 MB more locked kernel memory per capture
  (about 34 MB in all; one ring per capture, shared by all CPUs) in
  the per-call modes.
  `--ring-bytes` still accepts 4K to 64M, and `--help` now states the
  default.
- When a run's command exits with a full ring, the final drain of its
  remaining events gets more time (it now grows with the ring's
  contents), and if it still runs out of time the report is published
  with a stderr line `root_tail_incomplete: deadline; remaining=N`
  instead of the run failing without a report. The remaining events are
  still counted.
- The Kubernetes DaemonSet's memory request is now 128Mi (was 64Mi):
  each concurrent capture holds about 34 MB of ring memory.
- `p11scope run` now pauses by default (`--pause auto`): a first run
  holds the child at loader hits until its probes attach, so early
  calls are counted instead of missed. `--pause never` stays available
  for runs that must not delay the child, and an `auto` pause that
  cannot start degrades to an unpaused run with a named gap instead of
  failing the child.
- Killing the observer with SIGKILL during a paused `run` writes no
  report (no handler can run); a child the pause held stopped resumes
  when the observer dies, through its SIGCONT parent-death signal (see
  `docs/usage.md` and `docs/known-limitations.md`).
- A stop that lands inside an active `auto` pause cycle now ends the
  run by signal with its report instead of a `pause coordination
  cancelled` error; the cancelled attempt counts one partial.
- Empty captures explain themselves instead of showing a bare empty
  view: the concise gaps block ranks count-explaining gaps first, the
  limits line says "recorded, 0 attached" for scan-only inventories,
  and discovery stops read as discovery events, never file counts.
- A stopped pass-0 collection is kept as scan-only inventory under
  every scope (`--pid`/`--system`/`--cgroup`) (modules and callers
  shown, counts not attached) instead of being discarded.
- On hosts without usable `uprobe_multi`, `inventory --system` and
  `inventory --cgroup` with the default `--capture auto` now exit 0 with
  a PARTIAL scan report carrying the `native usage feed unavailable` gap
  (was: exit 1 with no report).
- Under `run`, an exhausted `--max-events` budget hands a live child back
  running and exits 0 (was: the child was terminated and the run exited
  143); the report carries the truncation marker. A capture error
  likewise hands a live child back running instead of killing it, still
  exiting 1 with the error and the surviving PID on stderr.
- Under `run`, an expired `--duration` whose pause cleanup failed now
  resumes and hands the live child back instead of killing it (unless
  `--kill-on-timeout` was given), exiting 1 with the cleanup error and the
  surviving PID on stderr.
- A `run` whose `--pause always` cycle is refused keeps its report:
  the sealed report names the refused pause instead of the run
  failing without one.
- Every observed mechanism id is shown with its counts: standard ids
  and 53 listed vendor ids (NSS, CloudHSM, YubiHSM, Luna) keep their
  `CKM_*` names as a display-only layer over the generic per-number
  counts, other ids at or above `0x80000000` show as
  `vendor-defined 0x…` with the exact number, and other unknown ids
  show as `unknown 0x…`. Previously only standard ids and a fixed
  list of NSS vendor ids were named and anything else showed as a
  bare number. The per-id table holds 256 distinct ids per capture;
  further observations shed into the named
  `evidence.mechanism_id_overflow` count and force `PARTIAL`, never
  silently.
- Known vendor mechanism ids resolve display-only `CKM_*` names over
  the generic per-number counts: 41 NSS ids plus 6 CloudHSM, 4 Luna
  and 2 YubiHSM ids. Removing the name table would change only the
  displayed name, never counts, publication or row presence.

### Fixed

- `inventory --system` binds usage on hosts with many endpoints (was:
  zero rows with `not_attached`).
- stdout/stderr keep working under sudo with the tightened kept
  capability set.
- The empty-report heading names refused providers ("none attached (N
  found, refused)") instead of claiming "no modules discovered" beside
  the stderr refusal line; a proxy closure still awaiting publication
  keeps the nothing-discovered heading.
- The nested-capture refusal says "no countable modules" instead of
  "found no PKCS#11 modules", and the discovery-stop hint lists stop
  reasons without repeating the subject.
- A scoped (`--cgroup`) capture on an overlay filesystem publishes
  the scan-found module as PARTIAL with its named gap when the
  file-identity witness is unavailable (was: the module was refused
  and the capture could show no countable endpoints).
- Transient admission-deferral scan refusals settle when the endpoint
  is admitted instead of staying refused (was: up to 2 endpoints
  reported as refused at very high call rates).
- A nested observer's `--system` capture starts on an idle node and keeps
  watching — an empty run reports PARTIAL with the `pid_namespace` cause
  until providers appear, then counts them — instead of refusing with
  `pid-namespace-mismatch` when zero modules are mapped at start.
- A nested capture that sees only its own container (`docker run`
  without `--pid=host`) warns at start and in the report ("only this
  container is visible; run with --pid=host to see the host") instead
  of silently covering the container alone. Views with other processes
  visible (kind nodes) are unchanged.
- `doctor` on the static release build samples the host's loader facts
  from init when the observer itself is statically linked, instead of
  warning that the loader is unbound on every host.
- A stalled stderr no longer stalls the capture: diagnostics shed
  with counts instead of blocking when stderr is a full pipe or
  terminal, and a capture with no free file descriptor still prints
  its refusal instead of exiting silently.
- System-wide captures no longer count kernel-thread exits as lost
  processes, retry loader attaches blocked by a racing exit, replace
  stale thread-ID entries when the loader binds, and disclose failed
  cleanup detaches as named gaps instead of dropping them.
- Guest and cgroup captures classify stopped and refused work
  correctly: returns that predate continuity are not counted, failed
  retirements count as unmatched, and retired refused joins count as
  semantic instead of unmatched.
- A stale manifest grants no semantic authority: replacement tables
  lend names only, never semantics, and non-standard, disagreeing or
  forged replacements stay count-only.
- System-wide runs no longer count p11scope's own short-lived
  self-check helper as a pending process.

### Corrections

- In v0.6.0, keys created during the capture that never got a
  label were summarised instead of listed: re-measured 2026-11-10
  on a 5-vCPU Fedora host (kernel 7.2.9, SoftHSM 2.7.0-rc1), the
  published v0.6.0, rc-5 and rc-8 all show 0 per-key rows at 6,250
  calls/s for 60 s. v0.7.0 lists such keys as per-key rows labelled
  `unknown`: on the development host at 6,250 calls/s for 60 s the
  cell shows one row with 187,499 started / 187,499 completed.
  Reruns on the remaining hosts are pending.
  On small VMs where hook events are missed, the affected key stays
  unattributable for the rest of the capture with a named gap;
  plain-path counts stay exact.
  See [Key-tracking rate ceiling](docs/known-limitations.md#key-tracking-rate-ceiling).
- In v0.6.0, a long `--system` capture on a host that starts and
  ends many processes used growing observer memory (about 1.2 GB for
  an hour on a busy host). v0.7.0 caps the capture file caches and
  restores the scan pin layer on every live rebind instead of
  stacking it: 15-minute churn soaks stay flat at 368 MB peak
  (VmHWM) on the musl static observer and 322 MB on glibc.
  See [Observer memory grows under heavy process churn](docs/known-limitations.md#observer-memory-grows-under-heavy-process-churn);
  bounded memory is planned for 0.8.0.

### Known limitations

The v0.7.0 limits live in
[docs/known-limitations.md](docs/known-limitations.md#known-limitations-in-070).

- A manifest capture watching around four thousand endpoints or more
  could shed calls with exact counted causes while per-endpoint detail
  stayed empty, and the run could exit nonzero. This was a known bug in
  v0.7.0, not a host problem; it is fixed in 0.7.1.
- On a busy host, a multi-threaded program that exits during a
  `--system` capture may be counted as one lost library-load link
  (`task_uprobe_link_losses`); the count errs on the side of reporting
  a loss. Planned for a later release.
- Above about 6,000 key operations per second, per-key rows can
  arrive seconds late and part of a window shows as exact named
  counts instead of per-call rows. Exact per-call rows past 6,250/s
  wait for the event reader planned for 0.8.0.
- A one-shot tool's first use of a provider no running program holds
  is still missed under `--system`; later runs in the same capture are
  caught by kernel file-open learning. Pass `--prearm-module PATH`
  for a known provider file when first-run coverage matters.
- Diagnostics on stderr can be lost silently in three cases:
  p11scope running as a different user than the owner of the terminal
  or pipe it writes to, an extremely low open-files limit (about 4)
  with stdout redirected and stderr a pipe, and a very slow stderr
  reader (some lines dropped without a count). Capture data and the
  report file are unaffected; fixes are planned for 0.8.0.
- On a busy host, a long `inventory --system --key-operations`
  capture could stop recording key operations partway through; the
  report stays PARTIAL with exact counts and no lost calls. Rerun
  the capture when coverage matters. The lane continues past
  transient audit-step interruptions since 0.7.1; see the 0.7.1
  limitations.

### Qualification of this release

The full qualification facts live in the [verification
record](docs/releases/v0.7.0.md#verification-record). The
final-candidate gate:

| Check | Measured result |
| --- | --- |
| Final candidate (source `00147d894`) | `ci.yml` ([43462011892](https://github.com/mingulov/p11scope/actions/runs/43462011892)), `privileged-tests.yml` ([43462011701](https://github.com/mingulov/p11scope/actions/runs/43462011701)) and `bpf-kernels.yml` ([43462011694](https://github.com/mingulov/p11scope/actions/runs/43462011694)) green on the exact candidate source (privileged needed a second attempt for one guest cell after a runner KVM-permission setup failure); `package-preview.yml` ([43472492183](https://github.com/mingulov/p11scope/actions/runs/43472492183), capture_mode=both) green including install-test and attest; `container-publish.yml` ([43477455945](https://github.com/mingulov/p11scope/actions/runs/43477455945)) green. Result: QUALIFIED. |

## [0.6.0] - 2026-11-06

v0.6.0 answers "which application used which key, and how": inventory
captures gain opt-in live key operations with per-category counts, and a
counter capture can promote one endpoint to full detail while the rest
stays aggregate. It also runs on newer kernels, proves more provider
tables complete instead of calling them PARTIAL, and hardens large
system scans and short `run` captures.

Live capture still requires a Linux x86-64 host with usable
`uprobe_multi` load and self-link capability under the current
credentials, normally Linux 6.6+ or a working backport (the same gate as
v0.5.0). Help, version, inspect, discovery, saved report read/diff and
genuine `inventory --capture scan` remain usable without the live gate.
User-facing limits live in
[docs/known-limitations.md](docs/known-limitations.md#known-limitations-in-060).

### Added

- `p11scope inventory --key-operations` opts in to live per-key tracking
  (default off; needs `--capture auto` or `native`). No manifest is
  needed when the tables qualify by standard interface linkage, an
  observed live function-list return, or a scan-proved sole complete
  table; anything else needs a rerun with `--manifest`. Ordinary builds
  now carry the journal and
  the birth marker, so no special build is needed; `P11SCOPE_JOURNAL=0`
  or `P11SCOPE_BIRTH_MARKER=0` builds without them. When rows populate,
  the snapshot carries a summary such as `key operations: rev 1
  populated; 1 session, 3 objects; sign 1 completed, 0 returned errors,
  2 active operations`, and the JSON report carries the per-session,
  per-object and per-category rows under `object_observations`. Attaching to an
  already-running process works: rows cover operations that start after
  the attach, earlier operations are counted in named gaps, and a key
  first seen before the attach reads `type unknown (not established
  while observed)`, never dropped. Starting the observer first also
  works, and
  no restart is needed either way. Views never stop as a whole:
  operations the observer cannot attribute with certainty are counted
  in named `not attributed` reasons instead of ending tracking; see
  [known limitations](docs/known-limitations.md#known-limitations-in-060).
- `--select-endpoint <FUNCTION>` names one endpoint function (for example
  `C_Sign`) for full detail while a `profile` metrics capture and a `run`
  metrics capture with `--counter-mode` keep counting everything else in the aggregate.
  Only `--pid` and owned-`run` scopes resolve; `--cgroup` and `--system`
  refuse by name. The name resolves once at start, the attempt is
  recorded in the report's additive `selected_detail` evidence object,
  and aggregate and detail counts are never summed.
- Repeatable `--exclude-module <path-or-name>` for `inspect`, `run`,
  `profile`, `trace` and `inventory` in every scope: the opposite of
  `--module`. Discovery stays automatic, except excluded files get no
  probes and use no slots. A full path excludes exactly that file by
  identity (a different file at the same path elsewhere is not
  excluded); a bare name excludes every file with that file name or ELF
  soname. Excluded files are listed as "excluded by you" (never
  silent), and the rest of the capture can still be `exact`. A
  `--prearm-module` or `--manifest` input that matches an exclusion is
  refused at startup (exit 2).
- Provider tables whose readable prefix is proven complete are reported
  with a full walk instead of PARTIAL. A 68-entry legacy table stamped
  PKCS#11 3.0-3.2 (such as SoftHSM 2.7, which reports 3.2) now reads
  complete on the discovery, manifest and inventory paths when every
  readable word checks out; when the proof fails, the report stays
  honestly PARTIAL. The `pkcs11-types`/`pkcs11-module` crates move from
  the pinned Git revision to the crates.io 0.2.3 release; the approved
  mechanism union grows from 463 to 465 entries (two proposed 3.3
  external-mu registrations).
- 7.3 support: live capture resolves the 7.3 exec-release hook (the
  `exec_mmap` exit) and the 7-argument `copy_vma` from host BTF, and the
  BPF kernel matrix loads every program on 7.3.1. A kernel whose hook
  shapes match none of the known prototypes refuses the hooks by name.
- Native inventory captures now report kernel event-ring loss. The
  report's `observation.semantic_capture.events_lost` holds the
  cumulative total, the `semantic calls:` stop line carries the same
  total as `lost`, and a `native capture events lost` gap names the
  loss. If the kernel's loss counter cannot be read, the report carries
  a `native capture events loss unknown` gap instead, and the count
  catches up on the next successful read.
- A same-address unload and reload between two scans is now disclosed
  instead of silent: the inventory report carries an additive
  `instance_reload_not_excluded` object with the module and instance
  references and the two counts. A finalize/initialize cycle inside one
  load still reads as one instance.
- A provider that loads while the capture stops is no longer dropped
  silently: the report names the newcomer in a gap, on both the live
  discovery path and `inventory --system`.
- With `--track-short-lived`, short-lived exits carry exit-time
  mapping verdicts: at exit the kernel reports the watched-provider
  slots it had recorded for the process, published as a
  `gap_exit_mappings` split beside `pid_descendant_gaps`. `mapped`
  means a slot named a watched provider file with no disqualifying
  refusal; everything else reads `unknown`. There is no "did not map"
  claim.
- Inventory pre-arm inputs are now pinned and reported: `prearm[]`
  carries one interval row per `--prearm-module` input with its watch
  state. A quiet pre-armed interval is a stated watch interval, not
  proven-exact coverage, except on an owned `run` that meets the proven
  bound.
- `p11scope run --user <name|uid>` (root only, like `strace -u`) starts
  the command as that account instead of the sudo invoker, with its
  supplementary groups from the account database (glibc may return only
  the primary group) and home environment (`HOME`/`USER`/`LOGNAME`/
  `SHELL` from its passwd entry, `XDG_RUNTIME_DIR` when
  `/run/user/<uid>` is provably its own (otherwise unset), `MAIL`
  dropped). Only `root` or `0` select uid 0; any other name or spelling
  resolving to uid 0 is refused as an unknown account. Without root,
  for an unknown account, when its group list cannot be resolved, or for
  a set-id observer it refuses with a plain message (exit 2) before
  anything starts; `-v` prints `running <cmd> as <user> (uid <uid>)`.
  The default is unchanged: under sudo the invoker, otherwise the
  observer itself.

### Changed

- An owned `run` child inherits the observer's environment unchanged
  (replacing the 0.5.x small allowlist), so the workload behaves as
  without p11scope. Only p11scope's own control inputs are withheld by
  name — the whole `SUDO_*` namespace and `P11SCOPE_*` — with one
  stderr line under -v naming them; apart from PATH, used to find CMD,
  values of inherited variables are never inspected or logged. Note sudo
  itself resets the environment first (pass application variables with
  `sudo --preserve-env=NAME` or as `env NAME=value ...` after the `--`),
  while anything exported in a root shell now reaches the unprivileged child.

- Terminal text is concise by default on every user-facing command
  (`inspect`, `inventory`, `profile`, `run`): the main results, one
  coverage status line, and a `run with -v for details` hint.
  `-v` / `--verbose` shows the full detail (every gap and reason,
  evidence, per-slot data, timing) plus informational stderr notes, and
  `--quiet` prints only the summary head. `--json` and `-o` are always
  complete. Default gap names are plain words; the machine names stay in
  JSON, and in `-v` beside the plain words. Informational stderr notes
  are suppressed by default; errors, actionable warnings, and the
  one-line readiness/outcome signals stay.
- Births under `--pid` are bound to the target's kernel start time, not
  the PID number, so a later process reusing the same PID gains no
  marker row or charge. Lifecycle records stay admitted by PID number by
  design; the consumer demotes stale ones.
- Startup checks the return-probe hazard with a small self-probe program
  instead of the full capture object, so the full object is verified
  once per start.
- Ring sizes grow where measured loss required it: the inventory
  lifecycle ring is 8 MiB, and captures with the key-operations lane
  load a 16 MiB event ring (12 MiB more locked kernel memory than the
  4 MiB default, about 1.9 s of 10,000 calls/s between reads). Costs are
  disclosed in the operator's guide.
- The forwarding layer (such as the p11-kit proxy) never crowds out
  real providers: it is admitted by what it publishes — only tables
  the application actually received attach, taking no heuristic
  slots. Calls it forwards are counted at the attached backend
  providers, named with counts on the gap line; calls the layer
  answered itself, including its errors, appear only on the separate
  forwarding line, and one layer call that reaches several providers
  counts at each. When nothing is published yet, a named gap says so
  and the capture continues; an operator-named layer keeps a
  reserve-capped prefix for the remote-client case. Under inventory,
  counter and broad admission a closure array that does not fit whole
  is refused whole with its demand stated. A real provider that still
  does not fit is admitted on the leading prefix that fits, with a
  named partial gap, and refused whole only when not even its
  strongest table fits.
- Inventory's endpoint budget rises to a 32768 default and a 131072
  maximum (`--max-endpoints`, 1–131072), so a host with several
  p11-kit copies (about 20K endpoints) is covered by
  `inventory --system` with no flag. The raise is measured on
  uprobe_multi hosts; Detailed's 512-slot budget and the counter
  modes' 8192 planner ceiling are unchanged.
- A discovery pass that cannot yet scan a caller (usually one with no
  observed call yet) now reports a `semantic admission deferred` note
  instead of a refusal: tracking starts at a later pass and waiting
  calls are counted. Calls past the 1,024-call waiting queue, or from
  callers never admitted, are still shed and reported as loss.

### Fixed

- `doctor` no longer spends minutes test-loading capture programs on
  kernels without uprobe_multi (for example Linux 6.1, where it took
  about 4 minutes). Live capture refuses there anyway, so those checks
  now read `skipped: this check loads capture programs, which need
  uprobe-multi` and the verdict stays capture unavailable.
- DONTUNMAP moves missed on kernels with the 6-argument copy_vma are now
  tracked (this affected 0.5.0 on 6.18.58 and current 6.6/6.12/7.2
  stable heads). The move hook read a fixed argument slot, so an
  `MREMAP_DONTUNMAP` move of a watched provider mapping went unnoticed;
  it now reads the returned mapping on every `copy_vma` shape.
- The Detailed capture object loads on Linux 7.4-rc1. Two intentional
  upstream verifier changes (new return-value checks and widened loop
  analysis) had refused it; the object is restructured without changing
  what it captures, which also cut verifier load substantially on 6.6
  through 7.3.
- Aimed captures admit first-come with no shared-scope reserve: `--pid`,
  or `--module` naming the providers to capture, admits in discovery
  order, while unaimed system/cgroup captures keep the reserve for late
  providers. Previously, under the old 8,192-endpoint ceiling, an aimed
  capture stalled at the 6,144 heuristic ceiling.
- `inspect --system --module` mirrors capture admission: an aimed
  inspection admits first-come (an over-budget provider admits its
  strongest prefix with the spill disclosed) instead of refusing whole
  modules at the shared reserve.
- Short `run` captures usually report full coverage now: the first stop
  sample waits until the child is seen stopped, and threads born after
  the pause are dated against the last provider-hook attach. OpenSC
  `--pause auto` runs report full coverage in quiet testing (50/50 on
  Fedora); occasional partials under heavy load stay disclosed.
- On busy hosts, skipped mapping hooks no longer stop counting for good:
  each skip raises a new fault era, calls across the skip are shed with
  counts and a named cause, and key operations the observer cannot
  attribute with certainty are counted in named `not attributed`
  reasons while exact rows continue for the rest.
- An owned `run` child that exits in the window no longer always voids
  the selected-endpoint detail: exits the observer can tie to the ended
  process count as exit-only and the detail renders the calls made
  before the exit. A short child that loads and exits at once can still
  void intermittently (about 1 in 10 runs locally); see known
  limitations.
- A refused attach slot no longer risks its neighbors: the slot is
  quarantined with its detach reason while unrelated slots keep
  admitting.
- An oversized mechanism approval union publishes its official-first
  subset and counts the rest, instead of refusing the capture.
- One bad `--manifest` object or `--prearm-module` path gaps only
  itself with a named reason; the capture keeps its good inputs and
  reads `PARTIAL` instead of aborting.
- A live discovery-ring failure keeps the prefix already pulled and
  gaps the rest, instead of dropping the tick.
- A stale rebuild the new scan cannot cover gaps with a named reason
  instead of aborting.
- `run --pause always` collects unpaused with a named gap when the arm
  fails, instead of failing the run.
- `sudo p11scope run -- tool` starts `tool` as the invoking user with
  the invoker's supplementary groups and home environment, as if the
  user had run it directly: groups come from the account database
  (glibc may return only the primary group; HSM and device-group
  providers keep working), `HOME`/`USER`/`LOGNAME`/`SHELL` from the
  invoker's passwd entry, and `XDG_RUNTIME_DIR` from `/run/user/<uid>`
  when that directory exists and is owned by the invoker (otherwise
  unset). The child keeps `no_new_privs` with clear capabilities. New
  `-v`/`--verbose` flag for `run` prints the restored identity as
  `running <cmd> as <user> (uid <uid>) (groups and home restored)`;
  without it `run` stays quiet about the identity. An account the
  observer cannot resolve refuses with a plain message before anything
  starts (DR-56).

### Known limitations

The v0.6.0 limits live in
[docs/known-limitations.md](docs/known-limitations.md#known-limitations-in-060).
Known issues in this release. Rate, latency and start-up figures below
were measured on the integration lane (see Qualification for the source
SHA behind each check the release rounds re-measured):

- Key operations sustain 6,250 calls/s for 60 s with exact rows; plain
  counts stay exact at 10,000 calls/s. 10,000 calls/s sustained for key
  operations is planned for 0.7.0.
- Key-operation rows lag their calls: p99 about 1.6-1.9 s against the
  1.5 s target.
- Key-operation tracking may not start in about 1 in 4 runs; plain
  counts are unaffected and a named gap says so.
- On busy hosts, skipped kernel mapping hooks shed counted calls and
  count unattributable key operations in named `not attributed`
  reasons.
- A foreign call still in flight at the seal is counted in named `not
  attributed` reasons; exact per-key rows continue for operations the
  observer can attribute with certainty.
- Past 16,448 refused processes, new untracked callers keep the plain
  per-call view with a named reason (about 14 hours at one new
  foreign client every 3 s).
- About 0.5% of `run` captures on overloaded hosts miss startup
  entirely and report incomplete with a named cause; never a wrong
  count.
- A child process can use a provider before it is watched; affected
  runs are marked incomplete.
- Container providers carry named unproven cases (multi-node clusters,
  CRI-O and the cgroupfs driver are not exercised).
- The overlay-identity witness proves up to 8 refused callers per scan
  and per pass; past the budget, callers take turns across passes
  while the rest keep the named `original_file_unproven` loss.
- Strict speed claims apply only on 6.6+ kernels with uprobe_multi;
  older kernels stay correct and finite, not fast.
- Per-key rows cover operations that start after the attach; earlier
  operations are counted in named gaps, and a key first seen before
  the attach reads `type unknown (not established while observed)`.
  No restart is needed: attaching to an already-running application
  and starting the observer first both work.
- Counts through the p11-kit proxy can include the backend's own
  internal calls and miss calls made before the attach; direct
  providers are exact.
- The key-operations reason can latch `authority_lost` ("per-key
  tracking stopped") while exact rows continue; read the rows and
  the `not attributed` counts.
- `inventory --pid` misses a short-lived caller's use; its calls
  fold to the module as unattributed use. `profile --pid` binds
  the same flow per caller.
- `run` (and `profile --pid`) observe exactly the started command,
  never its descendants. Multi-process workloads need `inventory --system`;
  `--cgroup` scope also admits them.

### Qualification of this release

The following scoped checks qualify the release candidate. Each row
names the source SHA it was measured on; SHAs differ because each
round measured on its own tip. The last row is the final-candidate gate:

| Check | Measured result |
| --- | --- |
| Privileged library campaign and quiet pressure set on Fedora 7.2.9 (source `762b289d7`, RC round 2) | Campaign 211/214: the 3 reds pin text RC2 intentionally changed (concise renderer), capture healthy in all three; pressure 5/5 under quiet exclusive; earlier reds closed except the `inventory --pid` one-shot shape, which stays a known issue (see Known limitations). |
| Strict browser cells and demo rehearsal on Fedora 7.2.9 (source `762b289d7`) | 48/48 strict browser cells; demo 4/4 in both orders (Firefox and Chromium) at the exact 60 s task command; an earlier rehearsal miss root-caused to the rehearsal script on `40808c51e` (script fix, no product change). |
| SoftHSM and Kryoptic sign flows on Fedora 7.2.9 (source `762b289d7`) | `run` and `profile --pid` PASS on both providers; the `inventory --pid` one-shot shape is a known issue (see Known limitations). |
| Guest kernel matrix CLI and inventory on 6.6.157, 6.12.111, 6.18.58, 7.0.14 and 7.3.1 (sources `762b289d7`, `324ac067f`) | CLI 23 pass, 0 fail, 1 nonqualifying, 5 expected-fail on every kernel with byte-identical summaries; inventory overlay+cap FAIL systematic on `762b289d7` (predates the overlay-witness fix), PASS on all 5 kernels on `324ac067f` (RC round 3). |
| Local release gates (sources `e2fd74b67`, `762b289d7`, `08906062e`, RC rounds 1-3) | fmt, check and clippy green; main library suite 7988/8129/8213 passed with 0 failed; `artifact_contracts` 202/202/202; Python suites 122/122; privileged no-route collect cell PASS. |
| Hosted CI on the round tips | `ci`, `privileged-tests` and `bpf-kernels` runs queued per round and not awaited there (round 3: 42235605621, 42235605493, 42235605637 on `08906062e`); round-2 CI on `762b289d7` failed all three workflows in areas the rounds never touched, triaged in the CI lane. The binding CI record is the final-candidate gate below. |
| Final candidate (source `a29f3c7fa`, RC round 6) | `ci.yml` ([42378274697](https://github.com/mingulov/p11scope/actions/runs/42378274697)), `privileged-tests.yml` ([42378274819](https://github.com/mingulov/p11scope/actions/runs/42378274819)) and `bpf-kernels.yml` ([42378274784](https://github.com/mingulov/p11scope/actions/runs/42378274784)) green on the exact candidate source; `package-preview.yml` ([42382646860](https://github.com/mingulov/p11scope/actions/runs/42382646860), capture_mode=both) green including install-test and attest. Result: QUALIFIED. |

The full privacy matrix and extracted-package recipient checks are separate
release gates. The limitation disclosures above also apply to successful
captures.

## [0.5.0]

Live capture requires a Linux x86-64 host with usable `uprobe_multi` load and
self-link capability under the current credentials, normally Linux 6.6+ or a
working backport. Capability is tested, never admitted by version. Missing
capability refuses with `uprobe-multi-required` before capture, output changes
or a user workload starts, including explicit `--attach-backend singles`.
Safe scoped Singles remains available on eligible hosts; PID Multi additionally
requires a proven kernel PID filter. Help, version, inspect, discovery, saved
report read/diff and genuine `inventory --capture scan` remain usable without
the live gate. Non-Multi live support may be reconsidered around 0.9.x; no
release commitment is made.

v0.5.0: official release builds read object attributes by default (FULL),
with the P0 build staying an explicit option. Text inventory snapshots
carry a `key operations:` summary line, over-budget inventory plans name
`--max-endpoints`, `--counter-mode` selections aggregate in the kernel
on eligible LP64 hosts. Discovery handles kernel threads and can retain a
single surviving thread's process view after an already-observed leader exits.
Groups first met after leader exit remain unadmitted.
User-facing limits live in
[docs/known-limitations.md](docs/known-limitations.md).

The older startup/refusal numbers retained in this entry are historical
measurements from before the host policy above, not current old-host support
or a product startup SLA.

### Scale and --system

- An inventory plan that exceeds the endpoint budget below 8,192 now names
  the fix: the refusal ends with `raise --max-endpoints (up to 8192)`.
  At the 8,192 maximum the hint is omitted.
- System scans treat kernel threads as verified absence: a thread with no
  memory mappings and the kernel-thread flag is recorded as having no
  providers instead of an error.

### Inventory output

- Text snapshots carry a `key operations:` summary line. This version
  never reports key operations, so it always reads `key operations:
  not reported by this version (planned for 0.6.0)`; per-category
  completed/failed/active counts are planned for 0.6.0. JSON reports
  `object_observations.status: "unavailable"` with reason
  `journal_unavailable` and empty object/key-operation rows.
- A combined key label is withheld when the class and key type are
  incompatible, instead of printing a misleading label.
- Edwards and Montgomery key types are recognized at their standard
  numbers in FULL object reads.

### Identity and containers

- Discovery can use a retained single live survivor after an already-observed
  leader exits, and confirms member-carrying reads through that member's
  executable. Groups first met after leader exit and groups with multiple live
  survivors remain unadmitted in live capture.
- The example Kubernetes DaemonSet raises the observer memory limit to
  768Mi.
- Knative qualification requires exact warm counts (1,200/1,200 observed).
  The first cold request observed 84/1,200 before probes attached, with no
  kernel event loss; this remains a disclosed coverage limitation.

### Privacy and capture

- The FULL object-attribute read set is approved in
  [allowlist-v3](docs/privacy/allowlist-v3.md): class, key type, token
  flag, value length, RSA modulus bits and finite EC parameters, with
  the result rules, retention table and publication section. Nothing
  else in v3 grants capture.
- `--counter-mode counts|timestamps|latency` selects kernel-aggregated
  capture for `profile`/`run` with `--mode metrics` on eligible LP64 hosts,
  subject to independent verifier, feature and memory limits. A refused
  start exits nonzero without a report or starting the requested workload.
- Startup readiness bounds are disclosed harness parameters, never a
  product cold-start SLA; see [known limitations](docs/known-limitations.md).

### Packaging

- Official release builds are FULL by default (object-attribute capture
  on); `--capture-mode p0` selects the P0 variant for the
  verifier-budget lane.
- Release packages record the capture mode and feature set in
  `RELEASE.json`.
- Update current host builds to Rust 1.99.1. Preserve the pinned BPF nightly,
  linker and historical 1.98.1 baseline; CI selects the host transition
  explicitly and gives each source/configuration its own build target.
- Bind compiler notices to the selected release and refresh verified Rust,
  LLVM runtime and helper-image inputs. Image/package metadata checks do not
  replace the separate installed and packaging qualification.

### Fixed

- Return-probe attachment requires the functional kernel safety assessment
  even when the process leader has no seccomp filter. Shared Detailed capture
  paths enforce the same check, covering filtered siblings and filters
  installed after attachment.
- An ordinary native-retirement refusal during a `--manifest` capture writes
  the incomplete report and returns nonzero on the first stop. Original
  ownership remains quarantined and replacement admission remains blocked.
- Provider discovery retains usable function entries independently of version
  labels, including 68-entry legacy tables labelled 3.2, sparse tables and
  acquired all-NULL tables. Unavailable words and unusable targets remain
  explicit; they no longer erase other usable entries. Partial manifests
  preserve their observed ordinals and useful targets without claiming a
  complete table or stronger semantic authority.
- `inspect` and discovery refuse corrupt ELF segments and validate mmap
  segment ranges instead of misreading them.

### Known limitations

The v0.5.0 limits live in
[docs/known-limitations.md](docs/known-limitations.md#known-limitations-v050).
Known issues in this release:

- Strict scale and speed limits apply to captures actually using Multi.
  Safe scoped Singles on an eligible host stays correct, finite and disclosed.
- Historical startup measurements remain historical; declared readiness
  bounds are harness parameters, not a product cold-start SLA.
- Counter modes need an eligible LP64 host and independent load/feature/memory
  checks. Stock pre-Multi hosts refuse early with `uprobe-multi-required`;
  no user workload starts.
- Per-call profile/trace capture stays fixed at 512 attach slots
  (2,112 only in the WIDE source build); counter banks share one
  65,536-entry return-value pool.
- A capture follows at most 256 provider loads and tracks at most
  16,384 program images; past either limit the report carries a named
  gap. Stopping a very large capture can refuse its fixed graph pool
  and end as a finite incomplete stop.
- Processes already running when the capture attached lose their
  first burst of calls; tools that exit before their first binding
  cannot join.
- A same-address unload and reload between two scans shows one
  instance, as does a finalize/initialize cycle inside one load.
- In containers, a process that loaded a provider before a copy-up is
  attributed to the copied-up file and its later calls are missed;
  restart such processes.
- A provider first loaded mid-capture can lose the calls made before
  its watch begins; the JSON states the unwatched window.
- A `profile` or `trace` output has no per-run marker for calls made
  before a provider's probes landed; inside a nested PID namespace
  attach can take up to about 7 s.
- A timed run shorter than the first full pass reports 0 callers with a
  `no complete collection pass` gap.
- Short-lived processes missed at system scale are counted only as
  gaps; their calls through attached providers still count.
- This version reports no key operations (planned for 0.6.0);
  mechanisms and API results are reported as before.
- A process whose main thread had already exited when first met is not
  admitted, and its calls are not counted.
- Loader inspection still pending when process custody ends can remain
  unavailable and produce a `discovery_truncated` gap; call counts are independent.
- A post-exec instance whose semantics cannot be proven appears as a
  named gap, not a joined instance.
- Historical 5.15 per-copy attribution and non-leader exec results remain
  unqualified; stock 5.15 is outside current live support and refuses with
  `uprobe-multi-required`.
- A load, one call, unload burst inside about 1 ms reads the same as
  no calls unless the child is held with `run --pause auto` or kept
  alive past attach.
- System identity checks through the userspace backend have a measured btrfs
  regression. The comparison on Fedora Linux 7.2.9 used GNU builds at
  `b58ef1b5`, compiled with Rust 1.99.1, and 400 processes × 8 mock providers
  over 10 matched rounds with
  equal coverage. Confirm-stage p95 rose from 66.600 to 84.055 ms (+26.21%);
  whole-pass p95 rose from 255.444 to 288.012 ms (+12.75%). These are scoped
  measurements, not bounds for every host. The default `auto` backend uses
  kernel identity where available; further speed work is planned for 0.5.x.
- In long system-wide runs, a live publication that stops making
  progress is abandoned after 6 seconds with a named gap; the capture
  keeps running and coverage reads partial.
- On some overlayfs setups before Linux 6.8, a provider whose /proc
  maps rendering cannot be proven carries an explicit unproven-maps
  note, and callers mapping it may stay unbound.
- The final 1,800-second SYSTEM+manifest soak passed on Fedora Linux 7.2.9
  with a 1,860-second observation window, exact physical call counts and a
  proven final drain. Semantic sheds and named-budget refusals remain disclosed
  in [known limitations](docs/known-limitations.md). The earlier failed run
  remains historical; 4 h and 24 h runs remain unqualified.

### Qualification of this release

The following scoped checks passed during release preparation:

| Environment | Checked behavior |
| --- | --- |
| Linux 6.6.157, 6.12.111 and 6.18.58 guests | 75 BPF roots per kernel: object loading and the declared verifier budgets. |
| Linux 7.0.0-38-generic | Four IA32 object canaries: FULL and P0 completion and blocked START, with exact counts, privacy checks and owned cleanup. |
| Fedora Linux 7.2.9 | Filtered-sibling and late-filter return-probe safety, short and 1,800-second SYSTEM+manifest soaks. |
| Ubuntu 26.04 GitHub-hosted runner | PID/system × metrics/profile capture: 20,000 exact calls per cell, zero event loss and proven final drain. |

Complete host CI, coverage, the full privacy matrix and extracted-package
recipient checks are separate release gates. The limitation disclosures above
also apply to successful captures.

## [0.4.0] - 2026-10-21

v0.4.0: `inventory --cgroup` scope, offline `inventory
diff` comparison, inventory diagnostics, executable naming for trace and
inspect output, opt-in caller cgroup metadata, explicit endpoint and
identity-proof controls, and hardened final-output semantics. The
object-attribute capture is not enabled in v0.4.0: the release bytes
build with the attribute gate shut (P0-only), so no BPF program reads
object attributes. Every profile, metrics and trace document discloses
this as structured evidence (`evidence.object_capture.available: false`,
`reason: "not_enabled"`), and `p11scope doctor` names it in its
`object-attribute capture` row. Counts, mechanisms and all other P0 facts
are exact; only attribute semantics are withheld. FULL capture stays the
default for diet/qualification work and returns when it fits the verifier
budget (policy: [docs/privacy/allowlist-v3.md](docs/privacy/allowlist-v3.md)).
Limits below live in [docs/known-limitations.md](docs/known-limitations.md).

### Added

- `p11scope inventory --cgroup <path>` observes a cgroup subtree, including
  descendants, across scan/auto/native and the existing output modes.
  Discovery retains the selected root, requires initial PID numbering with
  matching procfs, and reports bounded partial work as explicit gaps. Quiet
  cgroup usage stays `unknown`: endpoint membership samples do not prove
  continuous residency and cannot authorize `watched_no_use`. Scoped native
  owner admission stays deferred, and public live cgroup qualification
  remains a development gate. See
  [docs/schema/inventory-v1.md](docs/schema/inventory-v1.md#cgroup-scope).
- `p11scope inventory diff before.json after.json` compares two saved
  inventory v1 snapshots as an ordinary user: no live process lookup, no
  provider load, no capture privileges. Readable text groups observations
  by recorded application path and module content; `--json` emits one
  `p11scope/inventory-diff/v1` document and `-o` saves it atomically.
  Counts stay separate per-window lower bounds (no deltas are inferred),
  and absence never proves removal. See
  [docs/schema/inventory-diff-v1.md](docs/schema/inventory-diff-v1.md) and
  [docs/usage.md](docs/usage.md#offline-inventory-comparison).
- `inventory --diagnostics <f.jsonl>` with optional `--diagnostics-pid <n>`
  records a separate JSONL file explaining native count reads, ownership
  changes, allocations and withheld growth (`--capture native` or `auto`;
  explicit `scan` is refused). Two rolling buffers retain recent history
  under fixed budgets; the footer reports spans, eviction, filtering and
  settlement independently. Delivery is atomic and private (0600),
  independent of the other final sinks. See
  [docs/schema/inventory-diagnostics-v1.md](docs/schema/inventory-diagnostics-v1.md).
- Trace rows carry an executable label when p11scope can establish which
  process image made the call, else `Unknown executable` with the retained
  PID/TID; previously printed rows are never renamed later. Cgroup traces
  need calls on both sides of a validated sample, and installed cgroup
  naming checks are still in progress. See the [trace privacy
  contract](docs/privacy/allowlist-v3.md#trace-executable-labels-p5u-2026-10-09).
- `inspect --pid --json` gains additive `application`/`application_status`
  fields naming the observed executable (path, device, inode, mtime, start
  time) or a finite reason when naming is withheld; text output shows the
  same detail. Consumers that ignore unknown fields stay compatible. See
  [docs/schema/inspect-v1.md](docs/schema/inspect-v1.md).
- `inventory --caller-metadata=cgroup` opts in to finite sampled caller
  context from the original retained process's cgroup membership
  (canonical container IDs and pod UIDs as lexical hints, never proof of
  orchestrator ownership). The default `none` opens no metadata files, and
  a genuine native caller-use binding is required. Installed
  multi-container/pod qualification remains open. See the [DR04
  contract](docs/privacy/allowlist-v3.md#dr04-caller-metadata-2026-10-18).
- `inventory --max-endpoints <n>` (1..=8192; 4096 when absent) selects the
  capture-lifetime physical endpoint budget, reported in
  `budgets.inventory_endpoints`; IDs are append-only and unloading a
  provider never refunds capacity. The 8192 upper bound is a candidate
  policy limit, not a measured release envelope.
- `inventory --system --identity-backend auto|userspace|kernel` selects the
  system-sweep identity proof backend, disclosed in
  `observation.identity`. Explicit `kernel` validates numbering, BTF,
  strict load and a functional probe before capture starts, or refuses
  with a named reason before any capture output is created. An explicit
  value under `--pid` is a usage error; the same holds under `--cgroup`.
- Repeatable `inventory --manifest <m.json>` retains explicit operator
  inputs to prepare a separate attested Detailed subset under `--capture
  auto` or `native` (`scan` plus a manifest is an argument error before
  output files open). The inventory document and event stream carry the
  additive instance projection (`instances[]`, `semantic_edges[]`,
  `observation.semantic_capture`, `instance_observed` and
  `semantic_edge_observed`); preparation alone does not activate positive
  instance delivery.
- The metrics lane now carries `attach_backend` like the profile lane
  (selection disclosure only; metrics gains no selection verdict
  authority), and static probe detach/reattach history is published
  through `skipped` records with two fixed reasons. `edge_observed`
  gains additive `identity_context`.
- The dashboard scrolls with `j`/`k` and cycles summary/evidence/gaps
  with `tab`. At small sizes a compact summary keeps one
  executable/module pair visible; below the useful compact size the view
  asks for a larger terminal.

### Changed

- Inventory text snapshots lead with an application/module overview:
  detailed retained paths, identities, states and coverage follow. The
  application label is the observed executable's basename (an interpreter
  stays `python3`, `java`, ...); missing names read `Unknown executable`
  or `Unknown module`; retired images say `Application executed a new
  image` and exited callers say `Process exited`.
- Final outputs are attempted independently. After `started`, a returned
  event-log error retires that writer while observation continues to its
  ordinary stop; the atomic `-o` commit and stdout are still attempted,
  any returned sink error gives exit 1 with sink-specific diagnostics,
  and `ended` is never fabricated or retried. On pipes, FIFOs and
  terminals, five seconds without a positive write fails stdout with
  exit 1; a later delivered stop signal cancels final output while the
  signal already used to stop capture permits healthy output. The native
  stop line now reads `p11scope: output attempts finished; ...`.
- Stderr diagnostics run through a bounded sink: a stopped or closed
  stderr sheds them instead of stalling capture, and delivery never
  determines the exit status.
- `p11scope-discover` prints expanded usage guidance and a `Manifest
  written ...` stderr line naming the explicit `--manifest` attestation
  the result still needs.

### Fixed

- A returned event-log error no longer loses the `-o` report (C5.4 I-4):
  the writer retires, the independent report and stdout are attempted,
  and each failed sink is identified. A readable `ended` alone still does
  not confirm successful sync.
- A run stopped with zero completed passes records a `no complete
  collection pass` scope gap plus one informational stderr line instead
  of exiting 0 with 0 passes, 0 callers and 0 gaps; exit 0, output
  schemas and gap accounting are preserved.

### Security

- `inventory --cgroup` refuses with `pid-namespace-mismatch` when the
  observer's PID namespace or `/proc` does not match, extending the
  fail-closed PID-namespace handling to the new scope; the refusal
  precedes report, event and diagnostic output creation.

## [0.3.0] - 2026-10-08

Per-edge entry counts end to end (DR-02 closed): the native inventory lane
publishes saturating lower-bound entry counts with first/last-seen
timestamps across the JSON document, the event stream, and the dashboard;
load-instance continuity with sharded discovery; a 2 MiB lifecycle ring
with fill telemetry; and the stale-quiet label fix.

### Added

- E16 execution-surface qualification checks that discovery finds, or
  explicitly refuses, PKCS#11 code in six shapes. A control provider and a
  synthetic client-side HSM proxy (socketpair only, no remote HSM) are
  admitted with exact endpoint counts. A table linked statically into an
  executable, and one reached only through `Vendor_GetFunctionList`, are
  admitted under `--module` as 104 identity-pinned count-only endpoints.
  Exports without a table get an explicit no-table record. Anonymous JIT
  code is never admitted. Unhinted `--system` skips the static,
  vendor-only and direct-export shapes without a record. E16 measures this
  as a coverage gap rather than claiming coverage. The new parts:
  - fixtures under `tests/fixtures/e16/` that share one hold protocol;
  - `tests/e16_execution_surfaces.rs`;
  - `scripts/qualify-e16-surfaces.py`, a provenance-bound privileged
    runner built on the receipt seams, whose `--self-test` runs in CI;
  - `tests/python/test_e16_oracle.py`, with a regression for each of the
    eight archived-runner defects.

  On the host, the hinted campaign passes all six surfaces. The
  system-mixed campaign stops at UNKNOWN because the 512-slot attach
  ceiling refused one surface. No product code changed. See
  [docs/qualification/e16-execution-surfaces.md](docs/qualification/e16-execution-surfaces.md).

- The native inventory lane publishes per-edge entry counts: an edge whose
  CALLER_USE row binds to an admitted caller incarnation reads `counted`
  with a saturating lower-bound `count` of entries since the pair's first
  record (including calls that returned errors), `since_ns` at that first
  record, and `last_seen_ns` at pass resolution — in the JSON document, the
  `edge_observed` event stream, and the dashboard/pager alike. A pair
  insert failure (the CALLER_USE map was full) reads `unknown` with the new
  reason `uncounted`, never 0, naming the `PairInsertFailure` evidence; no
  watch starts again in that capture. `edge_observed` also emits count
  changes at most once per edge per 10 s with the latest count; class
  changes still go out at once and the final sweep stays exact. See
  [docs/schema/inventory-v1.md](docs/schema/inventory-v1.md) and
  [docs/privacy/allowlist-v3.md](docs/privacy/allowlist-v3.md).

- The native inventory oracle checks per-edge counts against the workload
  ledger: P1/P2 edges read `counted` (even the unattested copy) with the
  exact attach-side count when the feed covers every in-window call, and
  must-fail fixtures cover above-ledger, published-0, absent-as-0 and
  pre-admission-counted outputs. DR-02 is closed by the M2 cost gate
  (counting overhead immaterial on every cell over 250 ABBA samples; 0
  count errors over 80 on-arm samples). See
  [docs/known-limitations.md](docs/known-limitations.md).

### Changed

- A process is a caller of a provider only through an executable mapping
  of it (owner ruling, C7 A6). Past the deep-scan cap, `inventory --system`
  now proves and counts only the executable (`x`) ranges of a provider in
  another process's `/proc/<pid>/maps`; ranges without `x` are neither
  proven nor counted. A process that maps a provider file only without `x`
  (a scanner `mmap`-ing it read-only) is no longer attributed as a caller,
  and is not an attribution loss or a coverage gap. A maps-key collision
  (btrfs subvolumes) on a data range no longer costs an edge whose
  executable range is proven to be the held file. Deep scans already
  required an executable mapping, so both paths now apply one rule. No edge
  is reported without a passed like-for-like proof, as before, and the
  schema is unchanged. Proof reads drop to about one per mapped library;
  the pass-time effect is not measured yet. See
  [docs/known-limitations.md](docs/known-limitations.md).
- The Inventory objects' lifecycle ring is 2 MiB (about 2,260 records),
  up from 64 KiB: at 1,000 exec/s with 448 processes the M4 cell reads
  zero ring loss, zero demoted edges and zero recovery rescans. The
  Detailed path keeps its 64 KiB compiled ring. Each Inventory drain
  records its producer-minus-consumer high-water fill, printed on the
  `P11SCOPE_STAGE_TIMINGS=1` pass lines and the stop line as bytes and
  ring share; the schema is unchanged (no new `observation.lifecycle`
  key). See [docs/known-limitations.md](docs/known-limitations.md).
- Past the deep-scan cap, `inventory --system` runs the phase-1 maps
  sweep and the confirmation reads on up to 4 threads (the observer's
  usable CPUs), each over a contiguous range of at least 256 processes. The
  reads of each thread are replayed in pid order against the capture
  budget, so attribution, losses, gaps and budget ceilings are exactly
  the serial ones; only wall time changes. The proof-stat pool now runs
  only on the serial path. Interleaved serial and sharded runs on one
  host at 4,096 processes cut the pass p95 from about 1.06–1.09 s to
  about 0.61 s on 4 CPUs and from about 1.06 s to about 0.75 s on 2 CPUs
  (one core with SMT), with identical output; these numbers are
  indicative.
  The phase-1 maps sweep of `--cgroup` and `--system` capture discovery
  past `--max-scan-pids` is sharded the same way.
  `P11SCOPE_SHARD_THREADS=1` (diagnostic) forces the serial path. See
  [docs/known-limitations.md](docs/known-limitations.md).

### Fixed

- Live inventory reads no longer show a stale `quiet` while a first use
  waits for its decision (DR-LIVE-LABEL-LAG). While the binder holds a
  read-but-undecided witness row of a watched caller's pid on the edge's
  module, the edge reads `unknown`/`pending_first_use`
  (`capture coverage lost | activity unknown | entries ?`) on the
  dashboard and in mid-run `edge_observed` records, and the watch's
  proven-clean instant is not extended over the row. Once the row binds
  the edge reads `witnessed` (or the unbound reason when it does not);
  the `-o` snapshot and the final sweep are unchanged and exact. The
  native oracle now compares every dashboard frame with the edge state
  at that frame's pass from the event stream. See
  [docs/known-limitations.md](docs/known-limitations.md).

## [0.2.0] - 2026-10-05

Module/caller inventory and usage observation, Kubernetes deployment, and
fail-closed PID-namespace and privilege handling. See
[docs/known-limitations.md](docs/known-limitations.md) for the v0.2.0 limits.

### Added

- `p11scope inventory [--pid <n> | --system]`: answers "which module is used
  by whom" over one snapshot pass or a `--duration` window. Reports callers
  (per process incarnation), modules (per physical object), and caller/module
  edges with usage coverage, lifecycle, and explicit gaps. `--json` prints
  the `p11scope/inventory/v1` document
  ([docs/schema/inventory-v1.md](docs/schema/inventory-v1.md)); `-o <out.json>`
  writes it atomically; `--dashboard` runs the live read-only dashboard
  (scrollable edge table, coverage header, bounded log tail; degrades honestly
  to snapshots on a pipe, never ANSI); `--event-log <f.jsonl>` appends the
  versioned JSONL observation-event stream
  ([docs/schema/inventory-events-v1.md](docs/schema/inventory-events-v1.md))
  with size rotation and retention accounting.
- `inventory --capture auto|scan|native` (default `auto`): the scan lane reads
  `/proc` only (every edge's usage coverage reads `unknown`, never a zero as
  fact); the native lane loads the Inventory BPF object, attaches every
  admitted provider entry, and binds each positive use to the exact caller
  image (`witnessed`) or reports module-level use by an unidentified caller.
  An edge whose entries were all attached under proven health reads
  `watched_no_use`. `native` that cannot start is an error naming why; `auto`
  falls back to scan with a named gap. Witness-only in this release: no
  per-call counts (see Known limitations).
- Native caller binding: each `CALLER_USE` witness binds through a task-cookie
  query on the incarnation's held pidfd, recorded after admission, with no
  exec or lifecycle loss since and no competing image. New JSON:
  `modules[].unbound_use`, `observation.native_witnesses` (rows/bound/unbound
  census with per-reason codes and per-row placement), exec retirement
  (`exec_retired`), exec-coverage gating, and the `ambiguous shared endpoint`
  rule. Zero false joins is the hard bar.
- The native lane attaches through uprobe-multi groups where a functional
  probe (never a version check) shows support: one immutable link per provider
  object per extend (8–96 entries per link, sized near 200 ms per attach), so
  hundreds of entries detach in well under a second on 6.12/7.x and
  `observation.retirement` reads `closed`. New
  `inventory --attach-backend auto|multi|singles`; `observation.attach`
  discloses selection, mechanism, fallback reason and PID-scope filter.
  `--pid` uses Multi only where the kernel pid filter is proven to cover every
  thread, else per-offset links bound to the target.
- The native lane drains the kernel lifecycle ring every 10 ms, including
  while a pass collects `/proc` on a worker thread; a found loss starts a
  bounded recovery rescan at once and stays reported.
  `observation.lifecycle` counts records, ring loss, malformed records, failed
  drains and recovery rescans.
- The event stream emits `edge_observed` in production (both lanes): a record
  when an edge is new or its class changes, at most 4,096 per pass with the
  rest counted and carried, plus one exact sweep before `ended`, so a replayed
  stream equals the snapshot. Each distinct gap is published once per run
  (`gaps[].repeats`, `gap_recorded`/`gap_repeated`, `ended.edges_unretained`).
- `inventory --system` and `inspect --system` attribute callers past
  `--max-scan-pids`: the cap bounds deep scans only; every other process
  whose maps show a pinned provider object is attributed after a like-for-like
  `map_files` proof (pidfd and start-time pin, maps re-read, exe identity
  unchanged). New `maps_matched` / `not_selected` states, `mapping.evidence`
  (`deep_scan`/`maps_match`), the reshaped `scan` block, and per-category
  `maps attribution` losses. The proof needs `CAP_SYS_ADMIN` or
  `CAP_CHECKPOINT_RESTORE` to follow `map_files`; without it nothing is
  attributed by maps and the `maps attribution` losses say so.
- Per-edge semantic summaries (S1): `edges[].semantics` labels plus per-edge
  `mechanisms` and `operations` aggregates where an authorized feed observed
  them; scan-only edges stay `unknown (semantic capture withheld)`.
  Same-file double-load detection latches affected edges to unknown with a
  named gap.
- `inventory --max-gaps <n>` (1–65,536; default 1,024): retained gap history
  bound; gaps past it count in `gaps_suppressed`, never silently.
- `P11SCOPE_STAGE_TIMINGS=1` prints per-pass inventory stage timings to
  stderr. `profile`/`trace` discovery gains per-stage timing, queue-age and
  resource evidence (`evidence.scheduling`).
- Kubernetes: `deploy/k8s` is a least-privilege node DaemonSet (drop ALL plus
  `SYS_ADMIN`, `SYS_PTRACE`, `DAC_READ_SEARCH`, hostPID, read-only cgroupfs,
  capped `/tmp`, read-only root, seccomp `RuntimeDefault`, no token, no RBAC)
  with numbered manifests and a privilege rationale; `k8s-profile-entry`
  targets a pod by `--pod-uid` (or `--cid`) and refuses ambiguous matches;
  `scripts/kind-e2e.sh` is the committed kind end-to-end test with ledgered
  workloads and concurrent per-pod captures.
- `p11scope inventory` publishes caller `pid`, `start_time` and `image.exe`
  (owner ruling FB-PRIV): `/proc`-derived caller identity, documented in the
  inventory schema and in the allowlist-v3 "Inventory caller identity"
  section, which is implemented in this release (the rest of v3 stays
  proposed; allowlist v1/v2 remain the implemented capture contracts). Nothing
  new is captured: every field comes from `/proc` reads the scan lane
  already makes.

### Changed

- `--system` identity proofs: the proof-stat pool (the bounded `map_files`
  proof workers) engages only for a batch of 128 or more ranges. Typical
  per-process batches are 30–45 ranges, so by default a pass runs the
  serial path, which measured faster: a quiet-window A/B at 4,096
  processes against the qualified cut (pool from 8 ranges) saved about
  230 ms per pass at 2 CPUs (1,797 ms vs 1,568 ms pass p95) and about
  625 ms at 4 CPUs (2,220 ms vs 1,595 ms), nearly all in the confirm
  stage. Results are identical by construction; only wall time changes.
  Indicative single-host numbers (2 physical cores with SMT, Linux 7.0,
  btrfs).
- Classic `profile`/`trace` `--attach-backend auto` is decided by functional
  probes, not the 6.9 version floor: multi only where the probe links one
  (and, under `--pid`, only where it also proves the kernel pid filter).
  New `evidence.attach_backend` in profile reports and the trace terminal
  record discloses the selection, any fallback reason and the `--pid` scope
  filter; a fallback is also printed on stderr before the readiness line.
- A written capture can now be `COMPLETE`. The Detailed stop gate refuses new
  BPF callbacks and waits for admitted ones to finish; when quiescence is
  proven, both terminal drains reach their quiescence positions with no record
  past them, and the build is x86_64, `evidence.drain_proven` is true and a
  clean run reports `COMPLETE` (`verdict_detail: "clean_proven"`). New
  `evidence.stop_quiescence`; the trace terminal `EVIDENCE` carries the sealed
  verdict with `final_drain` equal to `drain_proven`. Every other terminal
  document stays `PARTIAL` (owner ruling B).
- A trace stopped by its event cap (`--max-events` or the 10,000,000 default)
  stays `PARTIAL` with cause `trace_truncated`, even behind a proven drain.
- The classic `inventory` loop ends cleanly on SIGINT/SIGTERM/SIGHUP: the
  stream's `ended`, the `-o` document and stdout are still written. The native
  stop writes the report first (at most 10 s of retirement wait), then finishes
  the detach after the report; a second signal once the report is written exits
  at once and the kernel releases the remaining links.
- The dashboard services the native lane through the same loop as the classic
  path and draws only inside service ticks with a non-blocking frame writer: a
  stalled terminal never delays capture. Shed frames are counted and reported;
  stderr diagnostics go to the log tail while the dashboard owns the screen.
- Every profile `mechanisms[]` row whose `params` is `null` now says why in
  `params_omitted` (`policy`, `no_shape`, `decode_failed`).
- The flat scan-cap gap is replaced by `discovery capped` (only when something
  stayed unexamined) or an `attribution complete` note; `scan.status` reads
  `complete` past the cap when nothing was left unexamined and nothing was lost.
- `docs/usage.md` documents the symlink policy (inputs follow and pin;
  outputs never follow), the cleanup progress lines, `cleanup incomplete` and
  exit 130, and the PID-namespace and paranoid ≥ 3 behavior.

### Fixed

- `inventory -o <out.json>` buffers the JSON write: a 4,096-process run
  issued about 557,000 `write` calls for the output file and now about
  2,100, and the pause before exit dropped from about 3.5 s to about
  0.1 s on that host. The document is unchanged.
- `p11scope-discover` re-reads its own `/proc/self/maps` (up to 4 times)
  when another thread's `mmap` tore the snapshot, instead of refusing
  with "unsorted or overlapping"; a provider that starts mapping threads
  during discovery no longer fails it. A parse error is never retried.
- PID namespaces: an observer outside the initial PID namespace no longer
  publishes a silent zero claiming exact observation. p11scope reads its PID
  namespace and checks the mounted `/proc` is that namespace's own; on either
  mismatch it refuses `--pid`/`run`/`inventory --pid` with
  `pid-namespace-mismatch`, marks `--cgroup`/`--system` `PARTIAL` with cause
  `pid_namespace`/`proc_namespace_mismatch`, and carries `pid_namespace`
  (`observer`, `kernel_pids`, `proc_pids`) in every document plus a `doctor`
  row. A `/proc` with no entry for the observer refuses every capture
  except `inventory --system`, which warns and carries the `pid namespace`
  gap.
- `perf_event_paranoid >= 3`: `doctor` and the refusal now name the sysctl and
  `CAP_SYS_ADMIN` (the uretprobe self-probe and live-discovery probes attach
  through `perf_event_open`, which paranoid ≥ 3 refuses without it) instead of
  a lockdown/LSM/seccomp hint. Capabilities are judged where the kernel checks
  them (child user namespaces told plainly; unreadable `CapEff` no longer
  reported as dropped `CAP_SYS_ADMIN`).
- A second Ctrl-C while probe links close returns through the stop path:
  exit 130, the published report intact, post-cleanup reporting and
  destructors run. A failed capture still prints its live discovery-noise
  summary.
- A trace `-o` file that does not exist yet is created unnamed (`O_TMPFILE`)
  and linked at its name only once attached; filesystems without `O_TMPFILE`
  keep create-then-remove. An existing trace file is truncated only after
  attach; a failed start leaves a previous file as it was.
- Frozen watches render as `watch ended` / `capture ended`, never `Armed`;
  retiring/retired reads re-poll custody; pre-stop custody loss freezes
  watches at the last clean read; system-scope lifecycle loss demotes watches
  stickily; watches are withheld once the caller-use pair set saturates.
- The k8s pod-cgroup resolution is anchored at the kubelet hierarchy root and
  rejects decoy paths; the DaemonSet docs require `CAP_CHECKPOINT_RESTORE`
  when dropping `SYS_ADMIN` (past-cap `map_files` proofs need one of the two).

### Security

- Under `--pid`, classic `profile`/`trace` no longer links pid 0: uprobe-multi
  links name the target where the kernel pid filter is proven, else per-offset
  links bound to the target. This closes the PID-reuse exposure and stops the
  ~3.6 µs/call cost in unrelated processes mapping the provider (two probes
  per call on a `-O0` fixture, measured on host 7.0).
- Fail-closed PID-namespace handling above (silent-zero → refusal/lossy
  `PARTIAL`); no new PIDs are trusted across namespace boundaries.
- `(dev, ino)` object keys are not trusted alone on filesystems where they
  are not unique: maps-match attribution proves every range through
  `/proc/<pid>/map_files` like-for-like against a self-mapping of the held
  object (btrfs subvolumes, overlay with xino=off), and deep scans refuse a
  path-swapped object under the same maps key. The range-proof skip applies
  only on ext2/3/4, XFS, squashfs and EROFS; tmpfs was removed from that
  allowlist (32-bit wrapping inodes).
- `p11scope-discover -o` publishes private (0600) and atomically, and refuses
  symlink/FIFO/socket/device/directory names and non-sticky world-writable
  directories. A `--manifest` that changes size while read is refused.
- Spawned children close inherited descriptors (`close_range`, with a fallback
  that enumerates only after refusal), so a sibling test's child can no longer
  hold another child's exec pipe open past its deadline.
- The k8s entry script requires pod-cgroup depth/shape to match a kubelet QoS
  layout and rejects candidate paths with control characters.
- The static observer now links musl 1.2.5 with Rust's CVE-2026-6042 and
  CVE-2026-40200 patches (was musl 1.2.3).

### Removed

- The Rust 1.88 MSRV: the release compiler (`.release-rust-version`,
  currently 1.98.1) is the only supported toolchain. The 1.88 CI job and
  floor assertions are gone; the digest-pinned helper build containers and
  the release licence notices move to `rust:1.98.1`.
  `rust-version` fields name the release major.minor (`crates/ebpf-common`
  stays at 1.97 with the pinned BPF nightly until the C7 bump).
- `k8s-profile-entry` API mode (`--pod NAME`, `--namespace`, `--container`)
  and its curl/jq dependency, `deploy/k8s/rbac.yaml` (observer Role) and
  `deploy/k8s/holder.yaml`. Pod targeting is by `--pod-uid`/`--cid` from the
  node's cgroup tree; the observer has no API token and no RBAC.
- `scripts/verify-k8s-attach.sh`, replaced by `scripts/kind-e2e.sh`.

### Known limitations

See [docs/known-limitations.md](docs/known-limitations.md) for the v0.2.0
user-facing limits (kernel tiers, scale, loss and coverage, scopes, counting,
platform, packaging). The v0.1.0 limits below stay for that release.

### Qualification of this release

Kernels: 5.15.221, Ubuntu 6.8.0-142, 6.12.111, 7.2.6, via
`scripts/qualify-release-matrix.sh` (vng guests, release binaries, Rust
1.98.1). The qualified binaries were built from `f824046`; the release
candidate differs from that tree only in the classic `--pid` attach path,
`--event-log` hardening, the `--duration` bound, a doctor refusal-string
wording correction, the 128-range proof-stat pool threshold, the
buffered `-o` write, the retried `p11scope-discover` self-maps read,
CI and test-fixture fixes, and the 0.2.0 version. The classic `--pid`
path was separately vng-qualified 9/9 on all 4 kernels.

Checks, per kernel: `--version`, `doctor` capability tier T1
(`capture available`), the public CLI matrix 13/0, the inventory scan
lane, native backend selection (per-offset with the disclosed probe
reason on 5.15, uprobe-multi on 6.8+), and the pid filter. The
privileged library runner passes 61/61 cells on 6.8+ and 57/61 on 5.15
(see [docs/known-limitations.md](docs/known-limitations.md): physical-identity
controls and non-leader exec handling are unqualified on 5.15). The
native C8 oracle, after the oracle fix on this branch (exec-chain rows
counted, dashboard frames compared at their own pass), leaves only the 3
C6 attested-delivery cells unmet on each kernel — `inventory` has no
`--manifest` flag, so attested delivery cannot be exercised.

Re-run from the repo root (release binaries for `<RC>` staged as
`p11scope`, `p11scope-lib`, `p11scope-bpfmulti` in the bin dir):

```sh
export CARGO_BUILD_JOBS=4 TMPDIR=/var/tmp/p11scope-ws-tmp
scripts/qualify-release-matrix.sh --rev <RC> --bin-dir ~/.cache/p11scope-vng/rc-qualify-bins-<RC>
```

The short measurement tier: M0 PASS (29 of 29 units valid, and 43 of 43
in the re-measure); M1 pass p95 on this release's code ~0.30 s at 448
processes and ~1.61 s (native) / ~1.70 s (scan) at 4,096, over the 1 s
target at 4,096; M4 lossless at 100 exec/s and ~100 ring records/min
lost at 1,000 exec/s (448 processes, native lane); proof-stat pool A/B
as under Changed. See
[docs/known-limitations.md](docs/known-limitations.md) for the numbers
and method. Explicitly out of scope for v0.2.0: a long soak and a v0.1.0
comparison (see [docs/known-limitations.md](docs/known-limitations.md)).

## [0.1.0]

First release. p11scope is a passive, non-interposing PKCS#11 observer for
Linux: it attaches eBPF uprobes to a running application's PKCS#11 provider at
offsets discovered from the provider's own function table, and reports which
functions, return values and latencies it observed — without replacing the
module, changing the application's configuration, or calling into the
provider during capture.

### Commands

- `p11scope doctor` — read-only preflight. Loads the real embedded BPF object,
  performs a self-uprobe, and reports one finite availability tier (T0–T4)
  for the host and an optional `--pid`/`--cgroup` target.
- `p11scope inspect --pid PID` — read-only discovery report: mapped providers,
  function-table surfaces, interface discovery and pinned file identities
  (`--json` for machine output). It loads no BPF and makes no PKCS#11 calls.
- `p11scope profile` — aggregate function, return-value and latency counts for
  a `--pid`, a `--cgroup` (and every descendant cgroup), or the whole machine
  (`--system`). `--mode metrics` reads the aggregate maps only and reads no
  call arguments in the kernel.
- `p11scope trace` — one line per completed call for a bounded window, ending
  in a machine-readable evidence record.
- `p11scope run [--pause never|auto|always] [--trace] -- CMD` — starts an owned
  command and starts capture before releasing it, so providers the command
  loads later are hooked through the loader/export path.
- `p11scope-discover --module /abs/path/provider.so [-o manifest.json]` — the
  optional offline helper. It executes provider code in its own unprivileged
  process and writes a `p11scope-manifest/5` manifest. The observer never runs
  it; passing its output with `--manifest` is an explicit operator attestation
  of function names and offsets.
- `--version` on both binaries prints the release version.

### Discovery

- Manifest-free memory-scan discovery of providers already mapped by the
  target, including stripped providers with no `C_*` symbols. Cumulative
  function-table support: PKCS#11 2.00, 2.01–2.40, 3.0, 3.1 and all 104 slots
  of the final 3.2 interface. Alternate, null or unreadable interface names
  are walked only as independently corroborated known prefixes.
- A newer minor version of a known major (a 2.x table after 2.40, a 3.x
  table after 3.2) is walked as a known prefix. The memory scan, the export
  path and `p11scope-discover` all read the 68 or 104 slots of the newest
  known layout. The appended slots are not hooked: the report names them as
  a surface gap and stays `PARTIAL`. A table with a new major version is not
  walked.
- Discovery continues while a capture runs: loader hooks on the five built-in
  entry points (`C_GetFunctionList`, `C_GetInterfaceList`, `C_GetInterface`,
  `NSC_GetFunctionList`, `FC_GetFunctionList`, plus `--hook-symbol`) pick up
  providers loaded after attach.
- System and cgroup inventory refreshes rotate bounded admission attempts
  past unreadable processes, allowing later callers to be considered without
  increasing the per-tick count or time limits.
- Every accepted provider file is opened once, pinned by descriptor and
  SHA-256, and re-checked with `fstat` before, during and after capture; a
  change sets `evidence.provider_changed` and forces `PARTIAL`.
- Static probes default to one multi-uprobe link per attach group on kernels
  6.9+ when the kernel accepts multi, falling back to per-offset links if it
  does not; below 6.9 the default uses per-offset links
  (`--attach-backend auto|multi|singles`).

### Reports and evidence

- `profile` writes `p11scope/observed-profile/v3` and `profile --mode metrics`
  writes `p11scope/observed-profile/v3-metrics`
  ([docs/schema/observed-profile-v3.md](docs/schema/observed-profile-v3.md),
  with a JSON Schema beside it). Optional discovery input is
  `p11scope-manifest/5`.
- Function-level call, error, return-value and latency counts come from the
  kernel aggregate maps (`STATS`, `RV_COUNTS`), which are the count authority:
  per-call event loss is counted and disclosed but never changes them.
- Every report carries finite gap counters and a verdict. A written report's
  terminal verdict is always `PARTIAL`: detaching a perf link does not wait
  for BPF callbacks already running on another CPU, so no terminal snapshot
  can prove a final drain. `evidence.verdict_detail` says what is behind it —
  `clean_but_unproven` (no gap), `attribution_only` (counts exact; a name,
  owner, mechanism or semantic interpretation withheld) or `concrete_gap`
  (an observation loss or degraded semantics) — and `evidence.gap_classes`
  lists the causing fields per class (`observation`, `attribution`,
  `semantics`). The live evidence line names the same reason.
- Manifest-free (scan-only) function slots are semantics-unverified and
  count-only; mechanism, session and lifecycle semantics need an accepted
  `--manifest`. They still carry standard function names when the provider's
  own `.dynsym` exports every standard name exactly where its table points
  (`discovery[].tables[].linkage: "exports"`); otherwise a row reads
  `unknown#<ordinal>`. Every row carries its exact target
  (`functions[].target`: pinned object identity and file offset) and the
  table positions that reach it (`functions[].ordinals`).
- `evidence.kernel_control` discloses the in-kernel accounting state: a
  `capture_halted` flag with finite reason names, and counts of owner
  admission and identity refusals. Any of them forces a concrete-gap
  `PARTIAL`, and p11scope prints one stderr line when capture halts.

### Privacy boundary

- The default capture policy is `allowlisted`: pointer-derived bytes reach
  output only by exact membership in a finite published set (a registered
  mechanism id or one of the 104 published function names). There is no
  decoder for PINs, key material, `CKA_VALUE`, labels, `CKA_ID`, plaintext,
  ciphertext, signatures, wrapped blobs, random output, raw mechanism bytes,
  raw session handles or ordinary buffers. Under this policy every mechanism
  has `params: null` and `templates.operations` is empty.
- The older unvalidated decoders exist only in a build with the
  off-by-default `unsafe-unvalidated-metadata` Cargo feature *and* an explicit
  `--unsafe-unvalidated-metadata` flag. The release artifact is built with
  `--no-default-features` and cannot enable them. That feature build loads on
  every qualified kernel including 5.15.
- The field-by-field inventory is
  [docs/privacy/allowlist-v1.md](docs/privacy/allowlist-v1.md) plus the
  [allowlist-v2.md](docs/privacy/allowlist-v2.md) extension. The secret-canary
  suite (`scripts/verify-canaries.sh`) plants sentinel PINs, keys, labels and
  buffers and scans every output and observer-owned BPF map for them.

### Safety

- On kernels where a uretprobe makes the target issue `__NR_uretprobe`, a
  seccomp-confined target could be killed by being observed. p11scope probes
  the kernel with its own child and refuses to attach to a confined target on
  an affected kernel unless `--allow-uretprobe-on-confined-target` is given;
  `doctor` reports the row.
- `run` never releases a root child: under `sudo` it drops the child to the
  invoking `SUDO_UID`/`SUDO_GID` account with no capabilities, `no_new_privs`,
  a small environment allowlist and no unrelated inherited descriptors.

### Fixed limits of the release build

- 512 physical probe-target (attach) slots per capture. Slots are lifetime
  allocations: a slot retired by an exiting provider is not reused
  (`slots` vs `active_slots`).
- 256 loader contexts per capture for late-load (`dlopen`) tracking.
- One capture-wide 512 MiB attempted-I/O budget for memory scans and
  scan-sourced file hashes, at most 256 MiB per scan/hash operation; 512
  accepted table candidates, 53,248 decoded table entries and 512 interface
  records. `--cgroup` and `--system` deep-scan at most 256 processes per pass
  by default (`--max-scan-pids`). Manifest inputs are capped at 16 MiB per
  manifest, 256 MiB per object and 512 MiB per manifest.
- Kernel-side capture state: a lifetime budget of 16,384 process identities
  per `profile`/`trace` capture (never reused; under `--cgroup` and
  `--system` every process created in scope spends them, whether or not it
  calls PKCS#11) and at most 16,448 threads with an in-flight call at once.
  Exhaustion is counted in `evidence.kernel_control`
  (`identity_budget_exhausted`, `owner_admission_failures`).
- The per-call event ring defaults to 4 MiB (`--ring-bytes`, 4K–64M); the
  live-discovery ring is 64 KiB for a named process and 2 MiB for
  `--cgroup`/`--system` captures. `trace` stops at 10,000,000 events
  unless `--max-events` sets another cap.
- Any bounded omission is reported and forces `PARTIAL`. The
  `wide-detailed-2112` Cargo feature builds a 2,112-slot profile from source;
  it is not the release artifact's profile.

### Platform and privileges

- x86-64 Linux, kernel 5.15 or newer. p11scope does not check the kernel
  version itself; an unsupported kernel fails with a named cause and a hint.
  Qualified kernels: Ubuntu 5.15.0-187, 6.1.188, 6.6.157, Ubuntu 6.8.0-142,
  6.12.111 and 7.2.6 (per-probe links below 6.9, uprobe-multi from 6.9),
  plus Ubuntu 7.0.0-31 on the host; see
  [Qualification of this release](#qualification-of-this-release).
- Capture needs root (`sudo`) or file capabilities on the observer binary.
  The attach floor is backend-dependent: the default tries uprobe-multi on
  kernels ≥ 6.9 and falls back to per-probe links if multi is unsupported.
  With multi active, `CAP_BPF` + `CAP_PERFMON` suffice to attach at
  `perf_event_paranoid=4` (measured 136/136); on the per-probe `perf_event`
  path a restrictive `perf_event_paranoid` needs
  `CAP_SYS_ADMIN`. Scanning a same-UID non-descendant also needs
  `CAP_SYS_PTRACE` under Yama `ptrace_scope=1`. See
  [docs/usage.md](docs/usage.md#privileges-per-environment).

### Release artifacts

- `p11scope-0.1.0-x86_64-linux-musl.tar.gz` — the statically linked observer
  with the BPF object embedded; the executable has no shared-library runtime
  dependencies.
- `p11scope-discover-0.1.0-x86_64-linux-gnu.tar.gz` and
  `p11scope-discover-0.1.0-x86_64-linux-musl.tar.gz` — optional, dynamically
  linked discovery helpers. Use the one matching the provider's ABI and C
  library; a static helper cannot `dlopen` a provider.
- `p11scope-0.1.0-source.tar.gz` — committed source plus the two pinned Aya
  archives. The remaining locked Cargo dependencies require network access or
  a pre-populated cache; toolchains and operating-system build tools are
  separate prerequisites.
- `RELEASE.json` and `SHA256SUMS` — release provenance and checksums for the
  public assets. The three binary bundles include project licenses, applicable
  third-party notices and build provenance. `scripts/build-release.sh` builds
  and verifies the binaries, remapping build-host paths so they do not embed
  the builder's home or checkout directory.
- Licensing: the observer is GPL-3.0-or-later and the BPF programs are
  GPL-2.0-only. `crates/ebpf-common`, which is compiled into both, is
  GPL-2.0-or-later.

### Known limitations

1. **Capacity.** The 512 slots are shared by every provider in the capture.
   `--pid`, `run` and captures aimed with `--module` admit providers in
   discovery order. `--cgroup`/`--system` captures without `--module` admit
   each provider whole or not at all, by value (`--manifest` providers, then
   corroborated tables, then heuristic finds, proxy closure arrays last), and
   heuristic finds may not use the last 128 slots (25%), kept for
   corroborated providers found later. A refused provider, or a refused growth
   of an admitted one, is reported with what holds the slots and forces
   `PARTIAL`.
2. **`--system` is a preview.** Whole-machine capture shares the 512 slots
   with every ambient provider on the host (NSS, `p11-kit-trust`, p11-kit
   proxies, …), takes seconds to start, and on busy hosts loses live-discovery
   records (reported as loss). Long
   `--cgroup`/`--system` captures of busy hosts can spend the 16,384-identity
   budget (about an hour at 5 new processes per second); later processes are
   then counted only as identity refusals. Measured on a desktop host
   (Ubuntu, kernel 7.0): the scan took 2.7 s and admitted four providers
   (272 slots, 544 probes) with exact SoftHSM2 counts, and refused the
   `libp11-kit` proxies whole, each needing about 6,000 more slots than the
   512 available.
3. **Coverage window.** Calls made before attach are not observed. Under
   `profile`/`trace --pid` and `run --pause never`, the first calls after a
   late `dlopen` can be missed before that provider's probes land.
   `run --pause auto` holds the child at each loader hit until the new
   provider's probes are attached: in qualification it captured every call
   of a child that `dlopen`s SoftHSM2 (2,000 iterations of six functions,
   plus setup), on the host and on all six vng kernels. A workload that exits
   within milliseconds can still end before attach completes. Manifest-free
   captures are count-only by design.
4. **Exec.** A `--pid` target that calls `exec` is not re-bound to the new
   image.
5. **Not observed.** Statically linked providers, JIT-generated or anonymous
   function tables, vendor-only interfaces (count-only or unknown), and calls
   through unsupported surfaces.
6. **Trace output** has no provider column; PIDs are host-namespace PIDs.
7. **Containers and Kubernetes.** `deploy/k8s` is an example, not a
   published image. Docker, shared-layer, kind and Knative capture is
   supported and passed on the release candidate; see
   [Qualification of this release](#qualification-of-this-release).
8. **`run` under `sudo`** clears supplementary groups; workloads needing
   an HSM/device group stay observable under `profile`/`trace` or a
   capability-carrying observer.
9. **Overhead** against SoftHSM2 `C_GenerateRandom` called back to back
   (about 0.8 µs per unobserved call) is about 4.1 µs added per call in
   `metrics` mode (6.3x wall clock), 6.8 µs in `profile` mode (9.7x) and
   5.5 µs under `trace` (8.0x). This is a worst case, not an envelope. With
   the default 4 MiB ring no per-call event was lost at that rate; aggregate
   counts stay exact even when events are lost. See
   [docs/usage.md](docs/usage.md#overhead-measured).
10. **Not claimed.** Continuous system inventory, caller attribution,
    capacity growth, cumulative counters across all providers by default,
    operation-level semantics beyond attested manifests, a first-use
    guarantee, supported event rates, long-duration/soak behaviour, and
    AArch64.

### Fixed during release-readiness work (2026-09-26)

Fixes to defects found while qualifying this release, before it was tagged:

- `run --pause auto` of a command that exits before its deferred loader scan
  keeps the capture and writes the report instead of failing with none.
- A `--pid` capture and a `run` capture whose target exits while live discovery is
  arming or preflighting end normally with their reports instead of failing.
- Already-loaded providers are named: tables whose ordinals agree with the
  provider's own exports get standard function names instead of `unknown`
  rows, and every row carries its exact target and ordinals.
- The verdict is split: a clean scan-only capture reads `attribution_only`
  rather than `concrete_gap`; the terminal verdict is judged on the final
  output accounting; the live line names why it is `PARTIAL`.
- `--cgroup`/`--system` admission is by value and whole-module with a
  capacity reserve, so ambient proxies (p11-kit) can no longer take every
  slot and starve the provider of interest; refusals name the slot holders
  and `--module`.
- A multi-process capture starts once and retires views that go stale
  meanwhile; a view's mount table is read once per scan; attach cells a
  candidate allocated but never linked are given back.
- In-kernel call-owner accounting no longer breaks under multi-core
  contention (it could halt all capture), and its state is disclosed in
  `evidence.kernel_control`; interface flags are published only as a finite
  class.
- `-o` refuses names that are not regular files (directories, `/dev/null`,
  FIFOs, sockets, symlinks) instead of replacing them, and keeps a previous
  trace file until the capture has attached; a closed stdout or stderr pipe
  no longer panics; Ctrl-C during startup is honoured without leaving
  temporary files; `inspect` of a target whose maps cannot be read exits 1
  instead of reporting no modules.
- `p11scope-discover --version`; release builds no longer embed build-host
  paths; hosted CI can run its manual release-preview job.
- A second SIGINT arriving within 100 ms of the first counts as one stop,
  not a second Ctrl-C, so a supervisor that delivers the signal twice no
  longer aborts cleanup.
- Refusing a writable `-o` directory now names who can write it, its mode,
  the missing sticky bit and the fix (`chmod g-w,o-w`).
- The profile live display redraws only when stdout is a terminal; into a
  file, a pipe or a service log only the final frame is printed, once, as
  plain text.
- Non-UTF-8 arguments no longer panic: path flags keep their exact bytes
  and `run` passes its command through byte for byte.
- `--cgroup` refuses a path that is not a cgroup v2 directory before any
  capture work, so capture and `doctor` agree.
- `doctor --extra-strict` passes a capable host: the three build-limit rows
  are listed as not counted, sysctl rows are `ok` when the process holds
  the lifting capability, and the verdict line no longer reads as if `run`
  cannot work.
- A BPF self-probe refused for lack of privilege is reported as missing
  privilege (run with sudo; `p11scope doctor` shows what the host allows),
  never as a seccomp-hazard refusal offering the override.
- Owned pauses chain: every confirmed stop installs a successor while the
  child is still stopped, so a provider's table publication is applied
  inside the causal cycle; a chain that ends with a table unpublished
  reports `PARTIAL` instead of running it silently unpaused.
  `attach_gap_ms` is no longer erased by deferred scans settled at process
  exit.
- `--cgroup`/`--system` captures load a 2 MiB discovery ring (about 2,260
  records) instead of 64 KiB, stage it into a bounded FIFO on every tick,
  wake on either ring, and read loop-end discovery loss fresh from the
  producer counters.
- An armed loader that never fired (zero hits) is no longer an observation
  gap: `loader_discovery` dlopen timing counts as a gap only when the
  loader actually fired.
- A live discovery frame runs under a 100 ms work budget and defers the
  rest of its work, in order, to the next frame; the stop flag is checked
  between items.
- Loader timing a full pause covered is `pause_protected`, not a gap:
  `loader_discovery` `dlopen_timing`, `initial_set_timing` and
  `initial_set_capture` each gain a `pause_protected` count, and the
  duplicate initial-set `skipped` entry is gone.
- Once probes are attached, `profile` and `trace` print one stderr line
  (`p11scope: capturing: N probe(s) attached; stop with Ctrl-C`), so
  scripts and supervisors wait for readiness instead of guessing with
  sleeps.
- Trace lines and `attach_failures[]` evidence escape target-controlled
  names and paths exactly like the terminal diagnostic and `inspect`.
- `profile` without `--duration` prints a one-line stderr notice that it
  captures until interrupted, matching `trace`.
- `-o -` means stdout for `trace` (and `run --trace`); `profile` refuses it
  as a usage error. No command ever creates a file literally named `-`.
- Stricter usage errors (exit 2): a repeated scalar flag, an empty-string
  option value, `--pid 0`, and a zero `--duration` are each refused naming
  the flag.
- On Linux 6.13+, every classic uprobe program keeps the task's kernel
  stack instead of the shared per-CPU private stack, fixing same-CPU
  preemption corrupting frames and halting capture with owner
  `start_key_mismatch`.
- The 6.9+ uprobe-multi endpoint programs opt out through their own empty
  `STACK_GUARD` program array, so sessions load on kernels that require
  program-array users to share the expected attach type.
- Each thread's in-kernel owner storage is created once and retained idle
  instead of allocated and freed per call, fixing refused calls under
  multi-threaded load with no per-call allocation on the hot path.
- `evidence.kernel_control.owner_poison` names exactly which owner
  bookkeeping invariant failed: `start_key_mismatch`,
  `start_count_mismatch`, `start_row_missing` and `directory_mismatch`
  sub-reasons beside `bookkeeping_failed`.
- The doctor `kernel.perf_event_paranoid` row is backend-aware: `ok` on
  uprobe-multi kernels (≥ 6.9) where paranoid gates nothing, keeping its
  warning and `CAP_SYS_ADMIN` lift on the per-probe path.
- Frame deferrals are counted in `scheduling.discovery_deferrals` as
  scheduling evidence, never a loss; only work still undone after the
  terminal drain is a loss.
- Queuing a polling rescan no longer forces `PARTIAL` by itself: only a
  rescan that finds a provider gained unwatched publishes a loss; a poll
  that finds nothing publishes nothing, and failed or retired polls are
  forgotten exactly once.
- On kernels before 6.8, providers on overlayfs are attached instead of
  refused. This covers containers on Debian 12, Amazon Linux 2023 and
  Container-Optimized OS, which previously captured zero modules.
  - The cause: `/proc/<pid>/maps` on those kernels names the backing
    layer's device, while the opened file names the overlay's device.
  - The check stays exact: p11scope accepts the file only when the kernel
    maps it at the target's device and inode.
  - `p11scope-discover` applies the same check, so it runs inside such
    containers, and its manifests work with `--manifest` there.
- A build compiled with the `unsafe-unvalidated-metadata` feature loads on
  uprobe-multi kernels (≥ 6.9) again. It failed there with `Invalid argument`,
  because kernels with the CVE-2025-40123 fix require every program sharing a
  program array to have the same attach type. The release build does not
  include that code and was not affected.
- The same feature build now loads on Ubuntu 5.15. Its
  `p11_entry_template_types` program exceeded that kernel's
  1,000,000-instruction verifier limit, because the types-only walk ran as a
  local subprogram the verifier re-explored per caller state. The walk now
  runs behind its own verified-once global, like the full template walk, with
  identical captured output. The release build does not include that code and
  was not affected.

### Qualification of this release

The runs below are pre-release evidence, not a claim that the final tagged
binary or source export passed these lanes. The public-command and Docker,
shared-layer, kind and fork-scope lanes ran on 2026-09-28 against candidate
`a7800dd`, using the static musl observer built by the official
`scripts/build-release.sh` path (SHA-256
`9da91f3a60c8404741303841fe2a02df77c4607768f0cdce454ad5730f1ed022`).
The release gate, privileged library suite, Knative lane and privacy canaries
built their own binaries from that tree. The later unsafe-feature verifier
fix has separate verification below; it does not retroactively change the
identity of the earlier artifact. The
[v0.1.0 GitHub release notes](https://github.com/mingulov/p11scope/releases/tag/v0.1.0)
record the exact tagged commit, hosted CI, final artifact checksums and any
qualification performed on those final bytes.

- `scripts/release-gate.sh --profile both`, fresh target directory: PASS.
- Public-command qualification (`scripts/qualify-public-cli.sh`: exact
  per-function counts for `profile`/`metrics`/`trace --pid`, `run` of a
  short-lived and of a `dlopen`ing child, a multi-thread exactness cell,
  `--system`, SIGINT publication, `-o` FIFO refusal): 12/12 on the host
  (Ubuntu 7.0.0-31) and 12/12 in virtme-ng guests on Ubuntu 5.15.0-187,
  6.1.188, 6.6.157, Ubuntu 6.8.0-142, 6.12.111 and 7.2.6.
- Privileged library suite (`scripts/run-privileged-lib-tests.sh`): 42
  passed, 0 failed on the host, on Ubuntu 5.15 and on Ubuntu 6.8. Five tests
  that need an external harness were skipped, the same five on each kernel.
- Container lanes on the host: Docker, shared image layer, kind pod,
  fork-scope and Knative scale-from-zero, all passed with exact counts.
- Privacy canaries (`scripts/verify-canaries.sh`): all 12 lanes OK, no
  leak.
- Overhead re-bench (`scripts/bench-overhead.sh`, host): all 15 observed
  samples valid; the numbers are in Known limitations item 9.
- `unsafe-unvalidated-metadata` 5.15 verifier fix (vng, root): the feature
  build's `doctor` program preflight passes on Ubuntu 5.15.0-187 and 6.8.0-142
  and on mainline 5.15.221, 6.1.188, 6.6.157, 6.12.111, 7.0.14 and 7.2.6. On
  Ubuntu 5.15 the pre-fix object fails at `p11_entry_template_types` with
  E2BIG (1,000,001 instructions processed). An unsafe `run` of a SoftHSM
  `pkcs11-tool -O` workload records identical template operations and
  per-function call counts with the fixed build on Ubuntu 5.15, and with both
  builds on Ubuntu 6.8 and mainline 5.15, with no event loss.

### Pre-release development history

Before this entry, this file described internal milestones (an early
schema-v1.2 MVP, a corrective lease/provenance lane that was later removed,
and the productization slices that led to schema v3). None of them was
released, and several of their statements no longer describe the product.
They are superseded by this entry and remain in the Git history of this file.
- In rare cases `--key-operations` could count a use under the wrong key; 0.8.2
  can do so too. It took a skipped hook at the start of a call that may free a
  handle (`C_DestroyObject`, `C_CloseSession`, `C_CloseAllSessions`,
  `C_Finalize`, `C_Logout`), the number of that handle given to another key,
  and a pause of the key tracking before the next check. The key of the uses
  after such a call is now unknown until the tracking has begun anew, and the
  report names the call and its time. `C_Initialize`, `C_SetAttributeValue` and
  a call that returns an invalid handle or session are treated the same way.
- A call whose start was not seen could hold up the key tracking for 6 seconds
  while a call of another process was not settled yet, and the calls beside it
  lost their keys; 0.8.2 can do so too.
- With `--key-operations`, a program that was started during the capture never
  got its keys back once its key tracking had ended for good; the later uses
  stood without a key. It now gets a new history like any other program. 0.8.2
  has this fault too.
- When a capture stopped with many calls still unread, only the first part of
  them was reported in detail and the rest as one number, although the stop had
  time left. They are now read in detail until that time is over; the limit of
  5 seconds is unchanged.
- `inventory --key-operations` could start without key sizes, or not at all
  for a while, because one library's file changed or was deleted between the
  scan and the setting of the hooks. A library with other bytes, or whose file
  could not be checked in time, is now left out alone and named in the report;
  the others are tracked in full. A deleted file with the same bytes is tracked
  for the programs that still use it, except on an overlay file system (in a
  container): there it cannot be checked again, so it is left out and named
  as changed.
- With `--module-only`, a function whose probe was refused is no longer also
  reported as one the file does not export.
- A library line of `inventory` with a total now says for how many of its
  programs the use is unknown.
- The `inventory` text no longer says "counted exactly for the last N" about
  a row whose counting had ended before the report was written.
- `inventory` could leave calls out of a row without saying so. A program that
  had the library loaded before p11scope set its probes lost every call it
  made until then, and its row read "counted exactly". The row now says that
  the library was mapped before the watch started and that earlier calls are
  not counted, as it already did for a program without counted calls. In the
  JSON, `edges[].entries.coverage.uncounted_before_ns` gives the instant, and
  the total of ended programs has `mapped_before_watch` and
  `uncounted_before_max_ns` (all new). Where nothing recorded shows whether a
  running program loaded the library before that instant, the row says that
  calls before the watch started may be missing: `maybe_uncounted_before_ns`,
  and `maybe_mapped_before_watch` and `maybe_uncounted_before_max_ns` for
  ended programs (all new). `profile` and `trace` name the
  libraries that were mapped before the watch started in one line.
  `inventory diff` does not compare the new fields.
- A record that arrives after its process has ended is no longer read in a
  new process that got the same pid: the call it reports is named as lost
  instead. See [KI-20](docs/known-limitations.md#ki-20) for the two cases
  that cannot be told apart.
- On a machine that had been suspended since it started, a pause at the
  wrong moment could make `inventory` take a program for a younger one and
  report its first call as a gap instead of under its name.
- `--module` with a file that no process uses, such as the old path of a
  snap or an updated package, waited the whole capture and said so only at
  the end, among the gaps. `inventory`, `profile` and `trace` now say it
  after the first look, name a file of the same name that is in use, and
  begin the summary with it. A path through a symbolic link that exists only
  on the host, given in a container, now finds its file.
- `profile --system` and `trace --system` now keep to `--module` and
  `--exclude-module` for a provider that they notice only when a program opens
  its file. Before, such a file was hooked and shown although it was excluded or
  was not among the named ones, and it could make the report partial.
- `--track-short-lived` on btrfs (the default of Fedora) showed
  every program that ended early as `unknown`; it now says what the program
  links to there as on other file systems. Kernels of openSUSE show other
  device numbers and still read `unknown` (docs/known-limitations.md).
- A library on FUSE, NFS, 9p or bcachefs that p11scope refused because it did
  not know the file system is now accepted when the kernel shows exactly this
  file in the memory map.
- `inventory --system` stopped naming a program once anything about its
  provider library changed except the content: `touch`, `chmod`, `chown`, a
  hard link added or removed, a copy renamed over it. Its later calls stood in
  gaps without a program, and the gaps said that the process had ended. The
  file is now read again in small steps. With the same content everything goes
  on, and no gap is reported. Calls made while it is read are reported a
  moment later, under the program that made them.
- After a package update during `inventory`, a running program that goes on
  with the old library file lost its name at the next scan. It now keeps it,
  and programs started afterwards are counted with the new file.
- A provider file inside a container could be reported as changed at the end of
  a capture although nothing had changed, because its path was looked up on the
  host. The same happened with `--prearm-module` under `--pid`.
- When the content of a provider library does change during `inventory`, the
  calls made before stay with the old file, the new content is counted as a
  new file, and the calls that belong to neither for certain are in one gap
  that names the program and says that the library file was changed.
- `inventory diff` listed programs as changed that had not changed, because
  another program of the same library had ended or could not be named. Only
  the program whose own record differs is listed now; the totals of a library
  stay in the JSON report but are no longer compared. See
  [KI-37](docs/known-limitations.md#ki-37).
- `scripts/getter-manifest.py` took the first of several functions with the
  same getter name without a word, so the calls of a second provider in the
  program were not counted. It now refuses such a name.
- `inventory -v` gave a number of caller images behind "unidentified use"
  that counted records, not images. The number is gone; the next line lists
  the processes.
- Stopping `inventory --key-operations` when much work was still staged, for
  example after many very short programs or on a busy machine, could take many
  seconds and end with `joint finish settle bound reached` or no message at
  all, and exit status 1. The last results are now worked through without a
  pause, and work that can no longer succeed is given up at once. What could
  not be settled is named in the report, and the exit status is 0.
- With `inventory --key-operations`, some lost calls of a program were
  reported as calls of other programs, and others only as a refusal without a
  number. Both are now listed under the program that made them, with their
  number and the reason; calls that reached no row at all have the new gap
  `calls missing from the key operations`.
- When a recording with `inventory` had to give up its last results at the
  stop, calls that were not worked through by then were missing from the
  mechanisms and the key operations without a word. The same happened, also
  without `--key-operations`, when more calls were waiting at the stop than
  are read in order. Version 0.8.2 has both faults too. Every call is now
  counted when it is read, and those the report cannot tell are one row of the
  same gap: `N calls were read but could not be told when the recording
  ended`. The line `semantic calls:` ends with the calls that are no key
  operation, such as `C_GetFunctionList`, in place of `calls not accepted`.
- `inventory --event-log` with a bare file name such as `events.jsonl`, in a
  directory where an earlier run had left rotated files, lost the event log
  at the first rotation: the run numbered its rotations from 1 again, found
  the name taken and wrote no more events. It now continues the numbers.
- `profile --system` counts the calls of tools that live a fraction of a
  second, from their second run on, also when the provider exports only its
  getter functions. p11scope now reads the function tables that stand in the
  provider file. With `--prearm-module` the first run is counted too. Before,
  only the getter calls were shown. Calls through a table that the provider
  makes while it runs can still be missing, and the report says so. Functions
  known only from the file can be shown without a name; `--manifest` names
  them. See [KI-57](docs/known-limitations.md#ki-57).
- The reports of `profile`, `trace` and `run` now name each library whose calls may
  be missing because its function table was not found or some of its functions
  could not be hooked, such as NSS's `libsoftokn3.so` under `--module-only`.
- Reports now say up to when they counted (`counted_until_ns` in JSON, and in
  the text view when the counting ended at least a second before the report),
  since the report's end time can be seconds after the last reading of the
  counters.
- `run` counts the calls that a short program makes into `p11-kit-proxy.so`
  itself, and into a wrapper such as `pkcs11-spy.so`; before, these calls were
  mostly missing and only the provider behind them was counted. See
  [KI-01](docs/known-limitations.md#ki-01) and
  [KI-02](docs/known-limitations.md#ki-02).
- `inventory --key-operations` no longer splits the key rows of a program that
  runs all the time when a short tool beside it ends before p11scope could
  follow it. The lost calls of the tool are still reported, and they no longer
  end the key tracking of other processes. When hooks that the kernel skipped
  end all key histories, the rows are still split.
- Lost calls of a short tool no longer stop all key tracking for 6 seconds
  (`joint audit made no progress`) when they came right after all key histories
  had ended. Other causes of such a stop remain, for example a call of an
  unknown process that does not end (docs/known-limitations.md).
- Two containers of one image share one provider library, each under its own
  path. When both paths were hooked, calls counted twice (4 reported for 2
  made), `inventory` listed each call at both files, and
  `inventory --key-operations` lost most key details. p11scope now asks the
  kernel whether files with the same bytes are one file, and hooks one file
  once. Its calls are shown under the path that was seen first. Where the
  kernel cannot say, the files are hooked one by one, the report is partial and
  says that a call may be counted at more than one of them. When both paths are
  named in advance and one of them later leads to another file, the report names
  that path; the calls through the other one go on being counted.
- With a provider in a container, the first calls of each new program were
  counted but not tied to that program ("made before a scan identified the
  program"). They now belong to the program that made them.
- A file that changes at the moment it is hooked is no longer hooked by
  mistake: the hook is taken back and the report says that the file changed.
- `inventory` could leave out calls of a program that was already running when it
  loaded its provider: on a small machine with `--prearm-module` 1 of 91 calls
  was shown, the others only as a gap. It is now rare; see
  [KI-58](docs/known-limitations.md#ki-58).
- When the program that used a provider first ended while others still used it,
  their calls in the next moments could be lost (93 of 273 in a test with
  `profile --system`), with one ordinary library file too. The hooks now stay
  while a program that p11scope has already seen uses the file. A new program
  that was not looked at yet can still lose its first calls then.

## [0.8.2] - 2026-12-25

### Added

- The inventory JSON gives two counts that explain the note about a
  library reload that cannot be excluded: `hook_misses`, the runs of the
  mapping and program-change hooks the kernel skipped, and
  `continued_across_misses`, the observations of a load kept across them. Both are in
  `observation.semantic_capture`.
- A profile report whose unresolved rows partly counted nothing gives
  `module_unresolved_counted_slots`, the rows that did count. Names are
  reported as unconfirmed only for those.

- Each counted row of the inventory JSON says through when its count is
  complete (`entries.coverage.until_ns`), and
  `observation.counting_ended_ns` says when the counting ended. The total
  of the ended callers of a provider says it with `until_min_ns` and
  `until_max_ns`. Removing
  the probes comes after that and can take seconds on a large machine;
  calls made meanwhile are not counted. The text says so when it took
  more than a second.

### Changed

- The code is reorganised: far smaller files, and each part of the
  capture keeps its state in one place that the compiler guards. The
  shared library crates that 0.8.1 only carried along are now what the
  observer uses.
- The tested kernel matrix moves from Linux 7.4-rc3 to 7.4.
- Totals are the sum over all providers. A proxy or a wrapper (p11-kit,
  `pkcs11-spy`) keeps all its calls in the total; a call that is passed on
  from one provider to another counts at each, and a report with more than
  one provider says so. The separate "forwarding layer" lines and the
  "Possible forwarding" hint are gone. In JSON `layer_totals.logical` is all
  calls, `forwarding` is zero and `made_by_recorded` is false. Who made each
  call will be shown in a later version.
- `inventory -v` lists the programs that ended next to the running ones,
  and says "at least" for their calls. Without `--key-operations` it says
  that key operations were not recorded and names the option. The coverage
  line says counts are complete since probes attached, not simply complete.
- `--forwarding-module` has no effect any more. It is still accepted, prints
  a note, and will be removed in a later release.
- The closing line `semantic calls:` gives under `joined` only the calls
  that the report counts. Calls that were read but not taken into the
  report were part of that number; they now stand at the end of the line
  as `calls not accepted`.

### Fixed

#### Wrong data

- The last calls of a process could be missing without a word when it ended
  before the counters were read again and its row had already gone into the
  total of the ended processes. Such a row now waits for that reading. If none
  comes within three minutes, or half of the places for callers are taken, it
  goes there at once and later calls are named in a gap.
- As soon as any other provider had a call, all calls of p11-kit-like
  providers left the total: with a local token and a remote one through
  p11-kit it showed about half of the calls. No provider leaves the total now.
- Calls of a process that changed its program shortly after it was found could
  be counted under the program it ran before. The first proof of a process now
  reads its program together with its calls' identity, and counts nothing under
  a name that differs. For a program on a user's own FUSE mount that even root
  cannot read, such as an AppImage, the text of its link is compared instead;
  the inventory and inspect do not show it.
- When the kernel skipped p11scope's hook at a program change, which can
  happen while many programs start at once, no later call was given to its
  program for the rest of the recording. The calls around the skip are now
  counted as lost, and the recording goes on after a new proof.
- **A provider seen while it is still being loaded no longer adds calls
  that never happened.** Its function tables hold provisional numbers
  until the program loader has filled them in. In a program at a fixed
  address, such as Debian's and Ubuntu's Python, a number could fall on a
  function of the program, which was then reported as failing calls of the
  provider. The provider's real calls were lost at the same time when
  several child processes used it in turn. p11scope now works the final
  values out from the file, and reads a table that needs the loader again
  until it is done. A table still unfinished then is a named gap.
- On an overlay with a kernel before 6.8, a short-lived program is named
  instead of `unknown executable`, when the layers of the overlay are
  on one file system (the kernel overlay that Docker and Podman use, not
  `fuse-overlayfs`). With layers on several file systems and no `xino`, or
  for a hard-linked program, the name is not proven and stays unknown.
- In NSS FIPS mode each application call counts once: a provider table
  entry that calls another probed entry of the same provider object
  (the FC_* wrapper calling its C_* implementation) no longer counts
  twice under one canonical name. A nested same-provider call on the
  same thread attributes to the outermost entry the application
  called; calls through different tables or providers still count
  separately.
  The fold is unconditional: a nested same-provider call still
  counts once, at the outermost entry the application called. A
  nested length endpoint under a kindless outer (a
  `C_VerifySignature*` over a sized `C_Verify` inner) now relays
  the inner's approved length scalar to the outer's key row, so
  it completes sized exactly once (the first nested relay source
  whose approved snapshot is accepted fills the row; later fills
  are refused); without a nested inner, or on a relay gap, the
  outer stays unsized, as before.
- `profile` and `run` grow `--count-internal-calls`: provider-internal
  calls (nested same-provider entries, tail-jump continuations) count
  additionally as a separate, labelled per-function count in text
  (`INTERNAL` column) and JSON (per-row `internal_calls`,
  `layer_totals.internal`), never inside application totals. Without
  the option one coverage line names the excluded internal calls.
  Tail-jump wrappers (kryoptic's exported bootstrap symbols, one call
  firing two entry probes with one return) count once as the
  application-called wrapper. The option is refused for `trace` and
  the `inventory` family. Inventory key operations also fold
  same-object nesting, counting once at the outer entry, but the
  inventory family has no separate internal-call count to label.
- A key's history no longer reads as complete after calls were dropped.
- The first call of a program that starts during an inventory capture is
  counted. It usually fetches the function table, and versions 0.7.2 to
  0.8.1 left it out, so **the counts of new programs rise by one**. The
  p11scope counters had it right all along. The gap `unproven setup seed
  excluded` is gone.

#### Missing calls

- **Calls made just before a process runs another program name their
  process.** They were counted without one. The row now carries the caller
  that made them when the exec records prove it, or else the program file.
  They also no longer hold up the calls of other processes, which waited
  two seconds and then lost their mechanisms and results.
- **A program that starts after the capture has started, and is read while
  it still loads its library, is read again at once**, also with `--system`
  and `--cgroup`. It waited for the slow round, up to 40 seconds or more,
  or was never watched, and nothing said so. A program whose mappings
  changed at each of up to 30 looks is a named gap.
- With `inventory`, a program that starts, calls a provider p11scope
  already watches, and exits between two scans is tied to the provider by
  its first call.
- Calls made before a process exits are kept, also when the capture
  stops, and keep their key details when the process ends while they are
  being processed.
- The last calls of a process that ended shortly before the end of an
  inventory capture are counted for it, and so are the calls a process made
  between the last look at it and its start of another program. This also
  holds for a process that ended before a second complete look at it, as
  happens on a busy machine, for one whose provider had to be proven a
  second time, and when many processes end at once. They were
  left out with a gap. Calls are still left out, with their number, when
  records were lost and it is not proven whose they are.
- For a provider that p11scope watches, calls that no row takes are
  normally given with their number, in a gap or as "at least" so many calls
  of an unidentified program. They were dropped without a word when the
  provider was never found in the process, and an unidentified program kept
  the number of its first reading: 44 calls could be told as one. The gap for a process that ended before a scan says how
  many of its calls have no key details, and no longer calls them
  unattributed, as they can be counted in a row.
- On a machine that keeps starting and ending processes, one that ends
  while p11scope adds hooks no longer discards the whole update, which
  could leave every new program without hooks.
- A library that loads between a process's scan and its loader hook is
  looked for again, in every capture scope.
- After a pause that p11scope gave up, libraries the program loads later
  are hooked again.
- Hooks held back because no file descriptor was free are attached once
  one is.
- A scan cut short is done again at the next update, and processes whose
  records are still waiting get their hooks on a busy machine.
- A file rewritten in place into a provider is read again.
- p11scope no longer maps a provider file to identify it, where doing so
  could drop the calls then in flight.
- Functions of a library that loaded while p11scope was closing its
  search for new code are hooked again once the search reopens. What is
  still unhooked when p11scope stops following the process, or when the
  capture ends, is reported as the `live export hook` gap, without a
  missed-call count. See [KI-54](docs/known-limitations.md#ki-54).

#### Crashes, stalls and pauses

- A thread that cannot be created (a process limit) no longer ends the
  run with a panic: the feature that needed it is refused.
- Key tracking no longer asks the filesystem to open a provider a second
  time, which could block on a hung network filesystem.
- A pause no longer leaves the program stopped when a hook wins it, and a
  hook using the pause at any moment no longer ends the capture.
- Under `--pause auto`, a failing pause costs that pause, not the capture.

#### Speed

- Names for programs not seen by a scan are found without holding up the
  capture: the system program directories are indexed in small steps and
  only when they change.
- The set of hooks is rebuilt much less often and in one pass, and a
  scan does not reopen files already found to be no provider. A busy
  machine spends less of the capture in this, at the start, while
  running and at the stop.

#### Reports

- A file that is being appended to while p11scope looks at it, such as a
  log, is no longer reported as a provider file that could not be
  examined. It still is when it is or was a possible provider, or when its
  start could not be judged. A program or library that exports nothing is
  no longer refused either.
- A process that maps memory while its list of mappings is read is
  examined all the same: a torn list is read again, up to eight times,
  before it is reported as a gap.
- On a busy machine a process that ends during a look-up is
  recognised as ending when p11scope itself loses the CPU: the proof
  counts its own CPU time and no longer only the time that passes.
- On a busy machine the record of finished processes no longer fills
  up and reports lost ordering: entries no waiting event can ask about
  are dropped once the kernel queue is known to be empty.
- Processes and provider files that end without a missed call no longer
  leave coverage gaps behind.
- Looking at a provider file in a container no longer adds the note that
  a library reload cannot be excluded: a private or read-only mapping
  p11scope itself makes of a watched file leaves the calls in flight in
  other processes with their load.
- Calls that cannot be tied to a process keep the provider on their row
  where it is known.
- A process that ended after the last scan is reported as ended, and a
  late arrival in a cgroup that reuses a freed internal slot is counted.
- What is lost at the stop is named: a lifecycle drain cut by the time
  limit, and a last publication that failed.
- With `-v`, a discovery step that was unavailable, or a provider that
  could not be examined, says why.
- With `--select-endpoint`, a `run` child that ends during the capture keeps
  the detail of its calls. The end was at times read as the start of another
  program, and with `--pause never` a call to `C_GetFunctionList` made while
  its hooks were being attached also withheld the detail
  (`promotion_caller_changed`).

#### Kernels and filesystems

- Programs running from an overlay or a mounted file are named.
- On an overlay with a kernel before 6.8, `--counter-mode` together with
  `--prearm-module` counts again, in `run` and in `profile --pid`, also with
  `--select-endpoint`. It showed no calls at all.
- Paths that are not UTF-8 are read, and process names that are not
  UTF-8 no longer hide a process.

### Known limitations

- Two containers of one image have two paths to one provider file. When
  p11scope hooks both, calls can count twice, and key details are mostly
  lost. When both run before a `--system` capture starts, the counts are
  right. Also in 0.8.1. See [KI-56](docs/known-limitations.md#ki-56).
- `inventory` call counts still include the calls a provider makes to its
  own functions. `profile`, `trace` and `run` count them apart since this
  release. See [KI-52](docs/known-limitations.md#ki-52).
- `inventory` does not notice that a process started another hard link of
  the program file it was already running.
- `profile --system` can show only the getter calls of a tool that lives a
  fraction of a second, when its provider exports only the getters. The
  report says partial. See [KI-57](docs/known-limitations.md#ki-57).
- `p11scope run` on a heavily overloaded machine still reaches a large,
  fast-growing process tree too slowly; the report names the deferred
  work. See [KI-50](docs/known-limitations.md#ki-50).
- On a busy host, the calls of one very short-lived child process can be
  counted for the provider without naming that process. See
  [KI-51](docs/known-limitations.md#ki-51).
- Rarely, a function table that sits across two memory mappings is missed
  without a gap. See [KI-53](docs/known-limitations.md#ki-53).
- A provider first loaded after per-key tracking starts gets no per-key
  rows in that run ([KI-48](docs/known-limitations.md#ki-48)), and
  Chromium client-certificate captures read PARTIAL although their counts
  are exact ([KI-49](docs/known-limitations.md#ki-49)).
- The [v0.7.2 limits](docs/known-limitations.md#known-limitations-in-072)
  not marked fixed still apply.

### Qualification of this release

The tag identity, hosted CI runs on the tagged commit, toolchain
versions, artifact hashes and the container digest are recorded here
after the tag is published; the release notes carry the draft
[verification record](docs/releases/v0.8.2.md#verification-record).

## [0.8.1] - 2026-12-18

### Added

- `--module-only <provider.so>` (repeatable; `profile`, `trace` and
  `run`) observes exactly the listed provider files and does no
  process scanning. Any process in the capture's scope that maps a
  listed file is observed, including processes started after the
  capture began, under each of `--system`, `--pid` and `--cgroup`. Under `run`
  the listed files are attached before the started command is
  released. A provider that is not listed is not observed and reads
  unknown, never zero; a copy of a listed file at another path or on
  another mount is not covered. The startup line names the mode and
  the report carries `discovery_mode: "module-only"`. It cannot be
  combined with `--module`, `--prearm-module`, `--manifest`,
  `--max-scan-pids` or `--track-short-lived`, and is not available
  on `inventory`, `inspect` or `doctor`. See the
  [operator's guide](docs/usage.md#observing-only-listed-providers-with---module-only).

### Changed

- Busy machines start watching new processes sooner. When one
  update interval runs out of time while setting up processes, the
  rest now continue on the next interval in bounded batches,
  without being scanned again first. Reports name this kind of
  delay with two new skip reasons in place of the earlier
  `discovery unavailable`:
  `tick deep-scan quantum exhausted; the tick's remaining views were deferred to the next tick`
  and
  `tick admission window exhausted; pending new processes were deferred to the next tick`.
- Six internal library crates (process files, work budgets, cgroups,
  held files, kernel probe attachment and file identity) are added
  to the source tree beside the observer, each tested against the
  observer's own code. The shipped binaries do not use them yet, so
  they change no behaviour. CI now compares p11scope with
  pkcs11-check 0.3.5 and requires equal per-function call counts in
  one run; other CI and test fixes ride along invisibly.

### Fixed

- A stuck file read no longer hangs `inventory`. Before, a read that
  never returned (for example on a hung filesystem) kept the run
  waiting with no report until it was killed. Work that stops making
  progress past the deadline is now abandoned after a short grace;
  the run ends with the passes it finished and the gap
  `collection abandoned (wedged worker)`. Slow work that is still
  making progress is not cut off.
- `inventory --system --key-operations` no longer stops attributing
  key operations for the rest of a run. With Firefox client-certificate
  signing and many tabs opening and closing, attribution could get
  stuck and later signs were lost without a gap. It now always
  resumes, or ends the affected window with a counted, named loss.
- `--cgroup` captures with several cgroups no longer pause
  identity sampling of a process for 60 seconds when the cgroups
  share one read budget; the sample continues on the next pass.
- On a busy host, a provider in a process whose first look-up timed
  out could be missed for the whole run with no gap. The process is
  now looked at again on the next pass, and any process that is
  never looked at gets a per-process `maps attribution` gap.
- Calls completed just before stop on a very busy host are no longer
  left out without a gap: the final sweep at stop reports exact only
  when it finishes completely, and otherwise names the missing part
  as a gap with lossy counts. This fixes
  [KI-21](docs/known-limitations.md#ki-21).
- `--provider-info` no longer drops provider, token or mechanism
  facts that could not be read without saying so: each one counts the
  new named gap `info_fact_unavailable`. This fixes
  [KI-23](docs/known-limitations.md#ki-23).
- A short-lived process that started using a provider while
  p11scope was attaching could be counted one call too high: its
  first setup call, which p11scope never counts, was counted. When
  the timing cannot prove whether that single call came before the
  attach, the call is now left out and the counted gap
  `unproven setup seed excluded` names the module (or the number of
  candidate modules when no single one is known). A process that made
  more than one call in that moment is still counted in full and can
  still read one too high; see
  [System-wide captures stay PARTIAL under process churn](docs/known-limitations.md#system-wide-captures-stay-partial-under-process-churn).
- In key-operation tracking, one brief kernel time-limit hit while
  checking a provider's loaded files no longer switches off
  key-operation coverage for the rest of the run: it now counts as a
  gap for that one item and is retried on the next pass. An empty or
  unreadable process memory listing is no longer read as "provider
  not loaded".
- When key-operation coverage is switched off for a run, a stderr
  line `p11scope: semantic coverage failed: domain=<domain> <cause>` now names which
  read failed.
- In `--counter-mode` captures, one lost call no longer freezes the
  whole counter view with the wrong cause `bank_routing`: each lost
  call is counted under its own named cause and the counters keep
  updating. A counter-mode capture on a host with very many possible
  CPUs (about 233 or more) no longer fails to start while it is
  within the memory cap.
- Kernel-side evidence counters no longer miss increments when calls
  run at the same time on several CPUs. A thread that exits in the
  middle of a provider call no longer leaves kernel table rows
  behind (in long runs these could fill up and make later calls
  lose detail); provider-info calls still open at thread exit are
  counted as a gap.
- A provider that is detached and later attached again under a new
  slot no longer leaves its detach-window summary open for the rest
  of the run with too few episodes and a frozen longest gap.
- Providers whose function table is found through a getter call no
  longer read PARTIAL with `discovery unavailable` because the
  memory page holding the table had not been read in yet; p11scope
  now reads those pages in before attaching.
- Six silent wrong outputs:
  - `inspect --system --json` reports the admission scope that was
    actually used instead of always `shared`;
  - `inspect` no longer shows the other overlay layer's digest for a
    file that exists on one side of an overlay copy-up only (it reads
    unknown instead);
  - a context-specific `C_Login` (the re-entered PIN before a
    signature) no longer clears the slot's login state;
  - unreadable `C_FindObjects` results are named as a gap instead of
    dropped, and an asynchronous completion that matches more than
    one pending operation is refused instead of given to the first;
  - aggregated per-function rows no longer merge rows that differ in
    authorization or in the module they belong to;
  - when a stale `--manifest` entry falls back to a scan, its function
    selection no longer points at the wrong functions.
- `p11scope inventory cbom` keeps a v3 profile's declared capture
  scope in the exported CBOM: the JSON `metadata.properties` carry
  `p11scope:scope`, and the concise, verbose and quiet heads name
  the scope instead of `(scope unknown)`. Only the declared enum
  (`pid`/`cgroup`/`system`) is kept. Anything else in the scope
  field, and older or reduced inputs without a scope, still
  export as unknown, so a forged scope can no longer pass as
  provenance.
- Reading provider files is bounded everywhere. Before, opening a
  very large file (for example a sparse one) on the host during a
  `--system` capture made p11scope reserve memory for the whole
  file, so any local user could get the observer killed for lack of
  memory. No file is skipped for its size: large files are checked
  from a bounded prefix, and a file that cannot be checked that way
  is reported under one of five new `learned provider file` skip
  reasons and counted in the new evidence field `learned_proof_gaps`.

### Known limitations

- `p11scope run` on a heavily overloaded machine (in our test, a
  4-CPU virtual machine with 8 CPU-burning processes) attaches to the
  processes of a large, fast-growing process tree too slowly to reach
  all of them in time. The deferred work is named in the report. See
  [KI-50](docs/known-limitations.md#ki-50). Planned fix: 0.8.2.
- On a busy host, the calls of one very short-lived child process
  are occasionally counted for the provider but not attributed to
  that process: the report shows them as unbound use with the reason
  that the caller exited. Seen intermittently in a stress test; also
  in 0.8.0. See [KI-51](docs/known-limitations.md#ki-51).
- Providers that call their own PKCS#11 functions internally are
  counted as extra application calls (NSS FIPS mode counts about
  twice). See [KI-52](docs/known-limitations.md#ki-52).
  Planned fix: 0.8.2.
- Rarely, a provider's function table or interface that sits across
  two adjacent readable memory mappings is missed with no gap naming
  it; also in 0.8.0. See [KI-53](docs/known-limitations.md#ki-53).
  Planned fix: 0.8.2.
- Rarely, when a library loads while p11scope is closing its search
  for new code, some of that library's exported functions stay
  unhooked until the process loads another library or is rescanned.
  It is usually reported as a partial pause, but not always; also in
  0.8.0. See [KI-54](docs/known-limitations.md#ki-54). Planned fix:
  0.8.2.
- A provider first loaded after per-key tracking starts still gets
  no per-key rows in that run. See
  [KI-48](docs/known-limitations.md#ki-48), listed under 0.7.3.
  Still applies in 0.8.1.
- Chromium client-certificate signing captures still report
  `discovery_truncated` and read PARTIAL; some heavily loaded Firefox
  runs do too. Counts stay exact. See
  [KI-49](docs/known-limitations.md#ki-49), listed under 0.7.3.
  Planned fix: 0.9.0.
- The [v0.7.2 limits](docs/known-limitations.md#known-limitations-in-072)
  not fixed above still apply.

### Qualification of this release

The tag identity, hosted CI runs on the tagged commit, toolchain
versions, artifact hashes and the container digest are recorded here
after the tag is published; the release notes carry the draft
[verification record](docs/releases/v0.8.1.md#verification-record).

## [0.8.0] - 2026-12-14

### Changed

- Wrap, unwrap and derive key-operation tallies name the operation key
  the family types: `probably DES3: 23` now reads
  `probably with DES3 wrapping key: 23` on wrap (`unwrapping key` on unwrap,
  `base key` on derive), so the family no longer reads as the
  wrapped key. Text reports only.
- Trace lines print mechanism names from the shared registry for
  every other registered id instead of bare hex (two ids already
  had names; unknown ids stay hex), matching what profile text
  already showed.
- The code is reorganised into smaller modules and files (the first
  move-only split); the reorganisation itself is not meant to change
  behaviour. Test tooling (guard-sweep coverage of the release
  checks) and CI/test fixes ride along invisibly.
- Dependency updates for security advisories: serde_json 1.0.151
  to 1.0.157, rustix 1.1.4 to 1.1.6, pin-project-lite 0.2.17 to
  0.2.19.

### Fixed

- Refresh retries and eviction follow the owning process generation
  across PID reuse: retried scans defer while their owning generation
  can still be reached, and file loss once the owning generation is
  proved to have ended; a reused PID no longer rescues the dead
  generation's work. This fixes the refresh-loss half of
  [KI-20](docs/known-limitations.md#ki-20); the attribution half
  stays open. Past the exit-order bound the run reads PARTIAL
  with a generic discovery skip instead of guessing.
- A deferred provider attach that loses its process generation is
  re-armed and rescanned on the next pass instead of dropped, unless
  the exit already accounts for it (retires
  [KI-42](docs/known-limitations.md#ki-42)).
- Pause/resume keeps exit-order bookkeeping across terminal-batch
  restore, so interim refusals judge against the exits in hand.
- Kernels without time namespaces compare clocks instead of reading
  unknown: absent time-namespace files mean one shared clock origin
  (retires [KI-41](docs/known-limitations.md#ki-41)).
  Unreadable time-namespace files now name the unreadable cause on
  the owned-detail-refusal diagnostic instead of the generic kernel
  message.

### Known limitations

- A provider first loaded after per-key tracking starts still gets
  no per-key rows in that run. See
  [KI-48](docs/known-limitations.md#ki-48). Still applies in 0.8.0.
- Every Chromium client-certificate signing capture still
  reports the gap cause `discovery_truncated` and reads
  PARTIAL, idle or loaded (10/10 idle; 10/10 and 5/5 loaded);
  Firefox runs without `--module` report it in about 1 run
  in 8 under heavy CPU load, not seen idle. The gap is named
  and counts stay exact. See
  [KI-49](docs/known-limitations.md#ki-49). Planned fix: 0.9.0.
- The [v0.7.2 limits](docs/known-limitations.md#known-limitations-in-072)
  not fixed above still apply.

### Qualification of this release

The tag identity, hosted CI runs on the tagged commit, toolchain
versions, artifact hashes and the container digest are recorded here
after the tag is published; the release notes carry the draft
[verification record](docs/releases/v0.8.0.md#verification-record).

## [0.7.3] - 2026-12-06

### Fixed

- `inventory --system --key-operations` without `--module` starts
  per-key tracking on a busy machine. v0.7.2 waited until the
  provider set looked the same for 8 scans, but it compared positions
  in each scan's own list, and those shift whenever other libraries
  are listed first, so the set often never looked stable and tracking often
  did not start in a short run. The check now compares each provider's file
  and content digest and counts per provider: one provider that stayed
  for 8 scans starts tracking while unrelated providers come and go,
  and tracking covers only the providers that stayed, so a short-lived
  provider copy deleted moments later no longer refuses the start.
  (When no provider stays for 8 scans, tracking starts over every
  provider after 40 scans; a copy deleted in that moment can still
  refuse that attempt, and the next scan retries.) While it waits,
  `key tracking: waiting for stable scans N/8 (providers changing:
  +A -D)` goes to stderr, or the dashboard when it is open; a run
  where tracking never starts ends with the reason and what to try.
- The container image (`docker run --pid=host ...`) reads the host's
  kernel build config through `/proc/1/root`, so key tracking starts
  without `-v /boot:/boot:ro`. Before, it refused with a bare
  `semantic_attachment_refused`.
- A refused key-tracking start names its cause: the reason names the
  exact site (for example
  `instance_tracking_unavailable:kernel_config_unreadable` with the
  next step), and the refusal's own detail goes to stderr, or the
  dashboard when it is open, each distinct refusal once per run. A
  provider file that changed before or while attaching no longer
  carries the misleading "cannot load or attach BPF programs at
  all" hint.
- A browser helper that exits while p11scope re-scans memory no longer
  marks the whole capture partial. The report names it under the gap
  "process exited during its memory re-scan", with per-exit evidence
  (process id, start time, executable, calls); exits the run could not
  prove appear as "exit not proven at capture end". The executable is
  shown from a `/proc/<pid>/exe` read taken while the process was
  alive; no process name or command line is ever published.

### Known limitations

- A provider first loaded after per-key tracking starts gets no
  per-key rows in that run. The report names each one it sees on a
  scan under `key tracking pending` (`semantic lane pending` when only
  the ordinary lane started), also when it unloads again before the
  run ends; one loaded and unloaded between two scans is not seen. See
  [KI-48](docs/known-limitations.md#ki-48). Planned fix: 0.8.0.
- Every Chromium signing capture reports the gap cause
  `discovery_truncated` and reads PARTIAL, idle or loaded (10/10
  idle; 10/10 and 5/5 loaded); Firefox runs without `--module`
  report it in about 1 run in 8 under load. The gap is named and
  counts stay exact; the cause is a brief loader-tracking overflow.
  See [KI-49](docs/known-limitations.md#ki-49). Planned fix: 0.8.x.
- The [v0.7.2 limits](docs/known-limitations.md#known-limitations-in-072)
  not fixed above still apply.

### Qualification of this release

The tag identity, hosted CI runs on the tagged commit, toolchain
versions, artifact hashes and the container digest are recorded here
after the tag is published; the release notes carry the draft
[verification record](docs/releases/v0.7.3.md#verification-record).

## [0.7.2] - 2026-12-05

### Added

- Finished `-o` reports survive destination I/O failures: for the
  buffered reports (inventory, diff, CBOM and diagnostics), a
  document-write failure (a full disk, a quota) saves the complete
  in-memory bytes straight to the recovery dir; for every report, a
  sync, handover or rename failure retries the commit once, then
  saves the finished capture there. Streamed profile and metrics
  reports save there only on that commit failure; on a write-time
  failure they fall back to the stdout rescue instead. The recovery
  dir is per-user
  (`/var/tmp/p11scope-recovered-<euid>/`, created `0700`
  owner-only, with the same leaf under `$TMPDIR` and `/tmp` as
  fallbacks), so one user's fallback never blocks another's; when
  the base name is occupied by a foreign object, the save falls
  back to a fresh unique sibling with one warning naming both.
  Files are `0600` `p11scope-<yyyymmddThhmmssZ>-<pid>.<ext>`,
  with one stderr line naming the `-o` error and the saved path;
  the command exits 1 because the requested `-o` does not exist.
  When the recovery save fails too, one stderr line carries both
  errors with `capture lost` and the command exits 1. Before the
  capture, one advisory stderr line warns when the destination
  filesystem holds less than 1 MiB (`may not fit`); the capture
  still starts. Final-name security refusals still keep the temp
  beside the destination without a fallback.

- Creation-site key metadata on `--key-operations` object views
  (section version 6): a successful creation return promotes its own
  observed finite template cells to established with per-field
  `source` (`creation_success` for promoted facts, `query` for
  queried ones; `CKA_TOKEN` still never promotes), and unseen fields
  on truncated, unsupported or partly-read templates — plus
  mismatched or unestablished Edwards/Montgomery curves on created
  keys — name a closed per-field `reason` in JSON with `-v` counts.
  HKDF (`CKK_HKDF`, value lengths 12/48) and Edwards/Montgomery
  (`ec_edwards`/`ec_montgomery` with ed25519/ed448/x25519/x448) keys
  label without a query; versions 1–5 stay frozen.
- Inferred key families and sizes on `--key-operations` rows
  (section version 7): families infer from operation mechanisms in
  native and scan-backed captures, sizes infer from operation lengths with the new
  `--key-sizes` opt-in (needs `--key-operations` and the full feature build,
  off by default; without it operation-length sizes read unknown
  and no length word is acquired, while families and
  creation/token-reported sizes still show). A refused sizes start
  retries the journal without sizes behind a `key sizes unavailable`
  gap instead of voiding key rows, and ECDSA lengths publish the
  size class unless the curve is established. Text gains
  parenthetical tallies plus `-v` per-row lines, CBOM qualification
  counts inferred use without reading inferred facts, and versions
  1–6 stay frozen.
- Provider, token and mechanism facts on inventory runs with the new
  `--provider-info` opt-in (section version 8; standalone, off by
  default; needs `--capture auto` or `native` and the full feature build).
  Observed content decides the output: modules with completed
  `C_GetInfo` evidence gain per-module `provider_info` records and
  one concise provider text line each, `--json` gains the optional
  top-level `provider_observations` section when token rows,
  mechanism rows or provider-information gaps exist, `-v` adds token and
  mechanism lines for the rows present, and CBOM projects
  manufacturer and library version onto library components, token
  rows onto devices and mechanism limits onto algorithms. Token
  serials and labels, session counts, memory sizes and clock
  readings are never captured; without a clean uretprobe-hazard
  safety assessment the run leaves usage entries only with a named
  gap. Versions 1–7 stay frozen.
- Standard post-quantum mechanism ids infer their family on
  `--key-operations` rows: ML-KEM and ML-DSA operations (the
  standard ids served by PQC-capable providers such as kryoptic,
  plus SLH-DSA) label from the mechanism id, while ML-KEM
  encapsulate/decapsulate lengths size the parameter set under
  `--key-sizes` (ML-KEM-768 from a 1088-octet ciphertext, as in
  the Firefox example in the operator's guide). NSS vendor PQC
  ids are covered by the next item.
- NSS vendor post-quantum key exchange on `--key-operations` rows
  (section version 9): key-operation tracking publishes the 53 listed
  vendor mechanism ids across NSS, CloudHSM, YubiHSM and Luna by number (previously withheld), so Firefox
  TLS key creation through `CKM_NSS_ML_KEM_KEY_PAIR_GEN`
  (`0xCE534380`) reaches the tables by number and by name; the NSS
  ML-KEM ids infer the ML-KEM family (the encapsulate/decapsulate
  id also sizes parameter sets from ciphertext lengths, keygen ids
  stay family-only), legacy Kyber keygen infers ML-KEM under its
  own note, and the NSS ECDHE keygen id infers EC. Unknown-key rows
  keep by-number terminal counts per observed mechanism id
  (`mechanisms`, sorted, at most 8 per row, further ids refused
  into the `unknown_mechanism_rows_refused` gap), with `-v`
  per-row lines; mechanism-less terminals keep no entry and row
  counters stay exact. Version 8 is taken by the separate
  provider-information section; versions 1–7 stay frozen.
- The tested kernel matrix moves from Linux 7.4-rc2 to 7.4-rc3.

### Changed

- Inventory JSON contract (JSON-consumer migration note; consumer action needed):
  proven-exited callers now fold out of the snapshot. `callers[]`
  carries only retained (live) incarnations: a caller whose process
  provably exited or exec-retired keeps its row until a published
  presentation has rendered it, then the row leaves `callers[]` and
  its edges and instances leave `edges[]`, `instances[]` and
  `semantic_edges[]`, folding into the new per-module `departed_use`
  aggregate (call counts, mechanism rows in the edge-row shape, summed
  operation keys with their settlement, and named identities up to the
  documented bounds). Inventory consumers that
  enumerate callers, edges or instances must also read `departed_use`:
  pre-fold snapshots keep exited rows in place, post-fold snapshots
  do not. New `budgets` counters (`callers.retired` /
  `retired_with_calls`, `edges.folded` / `folded_entries`,
  `instances.folded`, `departed_use`) account the fold. The event
  stream keeps its shape but its edge and instance keys are a
  superset of the final snapshot (every folded row streamed at least
  once); the missing keys count into `budgets.edges.folded`
  and `budgets.instances.folded`. `inventory diff`, the text views
  and `inventory cbom` (application components, app-to-provider
  joins and mechanism totals rejoin from `departed_use`, with drops,
  saturation and overflow as named unknowns) already consume the
  aggregate. Inventory text names folded departed callers per module:
  a `departed use:` summary row counts the folded callers, entries
  and edges (plus any identities or mechanisms past the row bound),
  and the concise head counts the retired rows behind it
  (`N exited without attributed calls`,
  `N departed callers folded with N calls`).
- Mixed-version inventory diffs are explicit: diffing a pre-fold
  (v0.7.1 or older) inventory against a current one carries a
  `pre_fold_before`/`pre_fold_after` limitation naming the older side
  (a Note in text output) and leaves `departed_use` out of the module
  facet for that comparison, so one exited caller no longer marks
  every other group on the shared module as changed; the folded group
  itself keeps presence `both` with its `departed_use` change.
- Downgrade note: 0.7.1 tools misread 0.7.2 inventories. Its diff
  refuses folded files whose gaps name folded callers, and where it
  parses, folded applications read as added or removed; its CBOM
  omits folded callers. Compare mixed versions with the 0.7.2 diff.
- A CBOM built from a current inventory links fewer
  application-to-mechanism pairs than one from a pre-fold file of
  the same workload: folded pairs are withheld as
  `p11scope:departed_links_withheld`, not joined.
- The machine profile schema leaves the four v0.7.2-new evidence
  fields (`pid_descendant_gaps_admitted`, `member_stop_attached`,
  `member_stop_unattached`, `coverage_retired_slots`) optional, with
  `dependentRequired` binding them all-or-none on profile documents, so
  v0.7.1 profiles and metrics validate against it. Current profile output
  always emits all four; metrics output now shares eight gap/learned
  counts with the profile lane (`pid_descendant_gaps`,
  `pid_descendant_gaps_admitted`, `member_stop_attached`,
  `member_stop_unattached`, `multi_rebuild_gaps`,
  `learned_staged_files`, `learned_event_loss`, `learned_cap_skipped`).
  The reverse breaks both lanes: the v0.7.1 schema rejects 0.7.2
  profiles and metrics (its closed evidence object rejects the four
  newer fields, and its metrics `not` branch fires on the newly
  shared keys).
- Retired counting coverage is disclosed instead of silently
  narrowing the capture (profile and metrics documents): when an
  attached counting slot retires mid-capture (a `run` member exits, a
  scope detaches), the affected records carry a `coverage_retired`
  unobserved window and `evidence.coverage_retired_slots` counts the
  retired slots.
  Run-tree retire windows attribute to the member that actually
  retired. A retire whose every scanned mapper exited or
  provably left the scope discloses nothing unless a process is later
  seen mapping the provider. Each module keeps at most 8 windows;
  a retire after the module's last window closed folds into the last
  one past the cap and counts in the record's `coverage_retired_folded`.
- In inventory documents, recovered scoped activations report as typed
  top-level `notes[]` rows (`activation_deferred`, `activation_unsettled`,
  `member_demoted`, `fold_deferred_oversized`, `coverage_superseded`,
  `refresh_interests_shed`)
  instead of gaps; `notes_suppressed` counts notes dropped past the shared
  `--max-gaps` bound. Notes never count toward PARTIAL.
- In inventory documents, departed native retention is accounted under
  `budgets.native_departed`: `pair_fold_memory_overflow` counts remembered
  witness-pair folds dropped past their bound, with later revivals in the
  affected window filing a disclosed gap instead of re-crediting.
- Runs with `--event-log` add top-level `event_output` to the inventory
  `-o` report and `--json` document: `complete`, `truncated` or `failed`,
  with the lines and bytes shed and the first shed cause. Runs without an
  event log omit the field.
- Doctor text names the answering binary
  (`Binary: <path> (p11scope <version>).`) so a shadowed install is visible.
- Operation counts changed for length-query conventions: `wrap`,
  `encapsulate` and `wrap_authenticated` no longer count a NULL-buffer
  length query as a completed operation. Total API calls and successful
  mechanism-call claims still count both calls.
- JSON-consumer note: in profile and metrics documents, three
  `skipped[].reason` values changed names (`process exited mid-flight`,
  `scan budget exhausted` and `no unique attached loader context`, all
  formerly `discovery unavailable` at their sites). The same vocabulary adds
  ten new values: `capture discovery work ceiling reached; the interval's remaining work was deferred to the next interval`, `table learning reached its 32-module per-capture cap; further provider tables were not learned`, `a learned provider's tables lost their pinned identity; its calls were not observed`, `a learned loader note never joined a planned row; its file is listed unattached`, `a learned note key names more than one live file; the note is listed without file details`, `no live pin remains for a learned note key; the note is listed without file details`, `counting probes were retired mid-capture; calls in the retire window were not observed`, `the pause arm failed before the first epoch; the owned child ran without pause protection`, `the release after a failed pause arm could not be proven; the owned child may have waited stopped` and `the run first-map stop was unavailable; descendants ran without first-map protection`.
  `unobserved_windows` gains the `coverage_retired` reason. Consumers that
  match reason strings or pin the v0.7.1 reason vocabulary must update;
  `discovery unavailable` itself stays for other sites. Pin the 0.7.2
  schema files; do not extend the v0.7.1 enum by hand.
- The `pid_descendant_gaps` text now splits short-lived process gaps
  into seen-after-start and never-seen counts (`N short-lived process gaps (A seen after start, B never seen)`), backed by the
  new `pid_descendant_gaps_admitted`, `member_stop_attached` and
  `member_stop_unattached` evidence keys.
- `inspect --system` now reports refused static entries as skipped,
  while `inspect --pid` still lists them: only the system scope
  applies the strict bind proof.
- The strict function-start proof (export agreement, or an `STT_FUNC`
  definition or `.eh_frame_hdr` FDE start at the offset) is the only
  way in for `profile`, `trace` and `inventory` attaching to a process
  that loaded its provider before the observer started, where no live
  getter return is ever seen and no manifest corroborates the table.
  The same named refusal appears for any stripped provider without
  `.eh_frame_hdr`.
  The closed native-witness `unbound_reasons` vocabulary also gains
  `clocks_incomparable`: a live cookie answer matched, but BPF hook
  stamps and admission stamps may not share a clock, so the observer
  refuses the first binding instead of risking wrong attribution.
- `inventory diff` flags `departed_use` and module-facet changes on
  every application that shares the module: departed aggregates are
  module-level facts, so one app's folded caller marks every SoftHSM
  user as changed.
- `inventory cbom` on an input that predates provider info (v0.7.1 or
  older) counts every qualified established fact under
  `p11scope:established_source_unrecorded` without naming the cause,
  and folded caller pairs report only as
  `p11scope:departed_links_withheld`: a CBOM built from a 0.7.2
  inventory links fewer applications to mechanisms than the same CBOM
  from 0.7.1.

- Key-operations watchdog recovery is now scoped where proof allows:
  a transient audit refusal or an audit no-progress trip on a running
  lane discards the staged calls of the sessions the watchdog proves
  stuck, or, when it cannot tell, of every session with calls in the
  interrupted batch. Those calls are counted under a named `semantic quantum abandoned; lane continues` gap. Sessions outside that batch
  keep staged proof and continue exact. Other sessions in the same
  process can share the stuck session's loss when it left an
  unresolved state-changing call. A seal consumer stalled without
  tripping is parked past its stall with its counted loss under a new
  `joint stuck consumer parked` gap instead of stopping the lane.
  Finish trips, refusals a re-arm cannot dispose (a permanent refusal,
  another step, a lane that cannot re-sync, an unreadable clock), or a
  spent continuation bound still stop tracking; the stop gap names
  the cause. After a counted per-session loss, retained rows stay
  exact beside the line `per-key tracking lost some calls; exact rows continue`;
  only a counts-only section reads `per-key tracking stopped`.
- A key-operations view whose only evidence is per-key loss now
  degrades to partial instead of voiding to unavailable: pending-key
  loss counts one named `outcome_lost` loss per pending key.
- Some calls are slightly slower in rare cases than in v0.7.1;
  optimization is planned.
- Concise coverage text now carries a `discovery retries: ...` row when
  retries were recorded (previously only `-v`, as `dominant retry class`).
- Local glibc builds cap malloc arenas at 2 unless `MALLOC_ARENA_MAX`
  is set; the static musl release build has no arena support and
  ignores it.
- CBOM now classifies `CKM_*_MAC` mechanisms as `mac`; in v0.7.1
  these fell through to the block-cipher family.
- `run --pause never` now stops descendants at first map (intended
  change from v0.7.1).
- The `--version` first line names the build flavour in parentheses
  (`p11scope <semver> (full)`, or what a limited build cannot do),
  so the operator can tell which build they have; scripts must parse
  only the `p11scope <semver>` prefix.
- With `--key-operations`, an overloaded finish now exits 0 with a
  typed cause and counted gaps when calls were observed (v0.7.1
  exited nonzero).
- When the return-value table exhausts, profile and metrics publish
  endpoint-exact rows with `evidence.counter_collection.rv_lower_bound: true`
  (per-return-value counts are a lower bound) and read PARTIAL with a
  counter gap.
- After a `--duration` end, the first Ctrl-C during the post-output
  detach wait is counted and the report's exit code stands (v0.7.1
  exited 128+signal); a further stop still exits 128+signal.
- Metrics captures now disclose short-lived-process loss instead of
  reading silently complete: `metrics --system` and `metrics --cgroup`
  read `PARTIAL` with the `pid_descendant_gaps` cause when any short-lived
  process is missed, and file the one `metrics short-lived scope` gap
  row when any gap went never-observed (all-admitted captures file no
  row: every admitted process was scanned at admission; its pre-admission
  life stays unobserved (PARTIAL)). Profile, trace and owned-run captures
  never file it (they learn with their own rows).

### Fixed

- A planned row a merge omits while pinless no longer forces `PARTIAL`
  when capture end proves nothing was lost: a canonical committed-state
  observation (at live-candidate commit, projection merge, or final
  settle — never from an uncommitted candidate store) recorded the same
  object re-pinned with exactly the same full opened identity recorded
  before the omission (maps key, held-fd identity and content hash,
  compared like-for-like), the file never diverged, and no per-module
  loss surface moved during the omission window, so the row settles to
  a `pin_omission_notes` note (with its window and counts) instead of a
  `skipped` row, and the verdict is unaffected. A re-pin with the same
  device/inode but different bytes, a file touched mid-window, any
  loss-surface movement, and omissions with no pre-omission baseline
  all keep their skip as before.
- The observer caps glibc allocator arenas at startup, so long quiet
  runs no longer grow RSS through unbounded arena creation; the cap
  does nothing on the shipped musl build, which has no arenas.
- A capture under a flood of short-lived processes no longer stops
  counting partway: a scan bracket starved of discovery work drops
  its decoded modules with the failure named (the v0.7.0 contract)
  instead of publishing modules whose identity checks cannot succeed
  and tripping the fail-closed key rejection for the whole capture
  (the v0.7.1 newcomer-flood regression). Brackets starved on other
  budgets still publish with the failure named.
- Atomic report handover now happens at commit, not at creation.
  The live report temp stays creator-owned `0600` for the whole
  capture; the handover decided at creation (`fchown` plus an
  explicit `0600` on the open descriptor) applies just before
  publication, so the future owner gains the file only with the
  finished report and can no longer append bytes the commit checks
  would accept. Event streams keep their at-create handover; all
  ownership and trust refusals are unchanged.
- `p11scope-discover` temp files beside the published output now
  carry fresh randomness per attempt, so a hostile provider sharing
  the directory cannot squat the temp name and block publishing;
  the temp entry is re-checked against the written file (device and
  inode) immediately before the rename, so a swapped entry fails
  closed with the final name untouched.
- Return-value breakdowns now count loss per item: a lost update is
  counted on the affected row, and scope-only losses count as unmatched
  returns instead of being mistaken for a scope-wide fault. When the
  return-value table fills, the breakdown is marked incomplete while
  endpoint totals stay exact.
- A profile/metrics `-o` failure the recovery dir already saved no
  longer also rescues the report to stdout; the stdout rescue now
  fires only as the last resort, after the recovery save failed. The
  saved-fallback line names the actual owner (`mode 0600, readable only by <user>`; `root-only` only for root-owned files).
- `run` captures no longer drop an attached provider when processes turn
  over: the turnover shape did not occur in 100 runs on 6.6 and 20 of 20 on
  6.12 and 7.4-rc2 (7.3.1 was not re-run), and loss in that turnover case is
  disclosed with a gap row.
- A scoped native-owner activation that was deferred or refused for an
  unsettled expected image resolves to a typed `notes[]` row once the same
  caller incarnation commits its owner, instead of leaving the cgroup capture
  PARTIAL; an activation that never recovers stays a loss row.
- Per-key tracking now resumes after an audit void: a voided feed reseeds
  onto a fresh birth with one `joint_reentry_completed` row per recovered
  feed, while the voided window stays counted. Feeds with no fresh proof do
  not resume; stuck-degraded feeds resume once their cooldown is served and
  the session is healthy, without waiting for another void.
- Run-learned provider tables are stricter: heap-resident tables without a
  file offset no longer persist as run authority (loud refusal through the
  unbound row), a rejected entry dependency no longer discards its whole
  module, cross-object getter forwards need verified export agreement
  (strict uncorroborated entries otherwise also accept a proven function
  start), and learning work is charged to the capture work budget; cap, bind
  and ABI losses file named gaps.
- The provider helper runs under a tighter isolated profile: direct
  cross-process memory access and fd theft are denied, as are
  mount-configuration, namespace-creation and non-route-netlink syscalls;
  set-id credentials are refused on the root-drop branch. Helper manifests
  publish through one validated path, discovered interface names stay scoped
  to provider mappings, and diagnostics record fixed text instead of
  addresses.
- Terminal rebind lookups derive their pre-copy-up marker exactly like
  direct binds, and unparseable ELF table counts are zeroed before charging.
- With `--key-operations`, folding an exited caller while a staged disposal
  drains no longer loses rows silently: folds wait for the drain, and
  mid-disposal loss counts as a named gap.
- A failed pause arm no longer leaves the started program stopped: the child
  is released, pause disarms (retrying an unproven removal), and the run
  continues with named `owned pause` and `run first-map stop` gaps;
  fully-paused loader timing no longer files a gap.
- CBOM and coverage output no longer drops mechanism rows without usable ids
  or malformed input rows: they count in unknowns tallies (nonzero-only JSON
  metadata plus the concise coverage line), and profile mechanism names are
  kept in CBOM output.
- Inventory runs preserve an inherited SIGHUP ignore, so captures started
  under `nohup` keep going after logout.
- Key-operation entries still open at stop dispose as counted stop-loss in
  the gap instead of abandoning the finish.
- Retiring the last Joint feed no longer hides proved key-operation
  rows or erases named loss counts: the fold carries the departing
  feed's finite counters and final authority into bounded
  capture-owned evidence, proved rows keep their status on JSON,
  JSONL and text, and the live-feed census decrements. A folded key
  operation keeps its provider/application join through bounded
  folded-instance keys; past the 4096-per-module / 16384 run-wide bounds
  it loses the join in CBOM (`keys_unjoinable`) and reads as an
  unidentified provider in concise text; rows and counts stay exact.
- Folded callers release their semantic binding, accepted-scan
  history and pidfd custody once quiescent, so the semantic budget
  recycles with the caller slots instead of refusing the 4,097th
  admission; a retained sealed gap pins its row until the normal
  finalizer drains it, and late receipts for a folded caller refuse.
- The streaming fold waits for each exiting edge and instance row's
  exact terminal payload instead of folding on a once-carried
  digest: a queued exit revision keeps its row until the FIFO
  carries it, so the event stream never ends with a stale count and
  no loss marker.
- The fold callback scans binder and pair tables once per
  publication instead of once per exited caller, folds at most
  1,024 callers per call with the remainder resuming next pass,
  and stops promptly on stop, keeping every count exact.
- The fold's stop and per-publication credit gate now runs before
  binder clearing, so a re-queued caller keeps its cookie bindings
  and cached attribution until its own fold runs.
- Concise inventory text names every module with folded departed
  callers on its own summary line (exact folded counts, up to three
  folded caller paths, past-the-bound tails), and the empty-view
  absence line no longer prints while folded associations exist.
- `inventory diff` joins folded callers into application groups:
  departed identities with a recorded path define the same group
  their live edge did, so a folded group keeps presence `both`
  with the new `departed_use` change code instead of reading as
  removed against a live snapshot.
- `inventory diff` reads folded inventories whose gaps name folded
  callers: a gap caller link in `c`-label shape keeps its pid, subject
  and reason with the link dropped (counted as `gap_links_dropped`),
  instead of refusing the file as a dangling reference. Module links
  stay strict, and pre-fold files keep the old refusal.
- `inventory cbom` counts a folded caller without an executable
  path once, not once per module it touched.
- The streaming fold re-certifies carried callers every pass: a
  credit-deferred row whose terminal payload changed while its
  revision waited in the FIFO keeps its row until the revision
  lands, instead of folding on stale membership and erasing the
  queued update with its digest.
- Folding a caller keeps a negative-only record of its ticket: late
  rows for a folded image still barrier the bound Joint history
  (same-cookie execs included) instead of disposing as another
  caller's, while healthy unrelated tickets still dispose; past
  4,096 folded tickets both other-caller proofs fail closed.
- Folding the last Joint feed of a capture that exhausted the
  key-row budget keeps the `partial/row_budget_exhausted` status
  instead of clearing to populated while the refusal stands.
- The fold paces its planning scans in stop-checked 64-unit strides
  against the operator's live stop signal, spends one extra credit
  per further member stride past the base rate, and drains released
  pidfd custody through one explicit handoff outside the per-caller
  loop, keeping single-caller folds atomic.
- A saturated folded-ticket index fails closed per domain and
  discharges with that domain's authenticated retirement, so a newly
  bound domain proves healthy tickets again; within a live domain
  the latch stays sticky.
- Fold admission charges each caller's member work before running
  it: a caller that does not fit the remaining credits waits for a
  fresh window, terminal certification and declared-layer matching
  pace against the live stop signal, rows leave the carry as
  decided so an abort keeps its suffix without rebuilding it, and
  released pidfd custody closes through a bounded queue serviced
  one pin per stop check.
- Deferred pidfd closes drain through the terminal path after output
  attempts, one close per further-stop check, with any remainder
  held in the established exit retention instead of closing in the
  teardown drop.
- Fold planning sizes every caller's edges and count-ownership
  summaries once per pass through the shared stop-checked stride and
  reserves the work before mutating, keeping every fold atomic.
- Terminal certification paces the caller-ID copy, the membership
  reads, the identity build with its path scan, and the carry stage
  through the shared stop-checked stride, committing the carry
  wholesale once it is complete; every declared module match costs
  a planning unit even against an empty module table.
- A caller costlier than a whole fold window remains in inventory,
  unfolded, with its evidence kept instead of folding past the
  budget: no window can reserve it, so each pass leaves it carried
  under a counted `fold deferred: caller exceeds one pass's fold budget`
  gap while fitting siblings fold around it. Fold commits
  read every member exactly once from the stop-paced per-pass index,
  matching the admitted cost, which charges one unit per touched
  module's departed identity alongside the member units; each
  identity lands inside that same member traversal, so no separate
  module pass runs uncharged.
- Captures that kept per-key rows but lost the live feed (a
  brief Firefox run, for example) now report `partial` with the
  named `live_joint_feed_absent` reason and show the retained
  rows in text beside a one-line coverage note, instead of
  `unavailable` with no rows. Completions with no mechanism
  name family `unknown` with the `no mechanism` reason.
- High-rate key operations no longer lose records when the tracking
  tables fill: lookups and allocation stay indexed at any occupancy
  in the fixed cells. The documented 4096 bound is unchanged.
- Run-wide unidentified caller images now fold past a 512-image
  retention window into per-exe aggregates with a counted overflow,
  so process churn flattens instead of climbing toward the caller
  budget. Memory still grows slowly on long busy captures; see KI-16.
- Departed tasks are now evicted from enumeration memory every pass,
  so the enumeration set no longer grows across a long capture.
- Repeated copies of the same run gap fold into counted aggregates,
  so gap volume stays flat on long captures while each folded repeat
  keeps its gap name and count.
- Same-thread nested provider calls now bind the outer creation's
  outputs (previously reported unbound):
  a call that starts and ends on one native thread strictly inside
  another open call on the same session (the known instance is the
  NSS softoken EC-keygen pairwise self-test) is classified
  same-thread nested re-entry: the outer creation's outputs still
  bind, while the inner call's terminal reports on the named
  `same_thread_nested` unknown row (object-observations section
  version 9) instead of `unbound`. Cross-thread or otherwise
  unprovable overlap keeps the conservative shape.
- Inventory newcomer counts exclude the uncounted setup seed exactly
  where it is proven: an on-time row whose first recorded entry
  passed through a plan-proven function-table-hook endpoint, whose
  caller spawned after the initial attach with the endpoint already
  live, bases past exactly that one call. Every other first-entry
  shape keeps base 0 (conservative toward retaining observed
  counts), and each rebased seed discloses its window through one
  `demoted count placed` gap recording a count of placements on its
  module.
- A stop landing during capture startup is honored instead of lost or
  fatal: the observer owns its stop signals before the host
  capability probe, so an early SIGINT/SIGTERM exits 1 with the
  startup-interrupt message. That exit 1 replaces the old behavior in
  the probe window — death by signal (exit 130) when the signal was
  not ignored, or a silently lost stop that ran on when SIGINT was
  inherited ignored by a backgrounded launch — and is intended.
- A folded caller whose edge was withheld but whose instances were
  observed now folds the instances' live semantic labels into the
  module's per-label distribution beside the edge's own label, instead
  of folding withheld-only labels with observed mechanisms from
  different sources. Labels and mechanisms always come from the same
  sources now; no bound is raised and overflow keeps its typed
  counters.
- A provider attachment skipped during startup, or on a pass that
  closed additions, is now retried where possible instead of filing a
  permanent gap beside exact counts. Retries stay within the existing
  pass limits and apply only where the attach would hook; cases that
  cannot be retried still report a gap. Startup races no longer leave
  a stale PARTIAL skip, except when an overfull scan pass leaves one.
- Pass markers and periodic totals in the event stream now carry the
  settled losses still awaiting disclosure (`pending_aggregates`),
  so a mid-run stream reads partial like the text coverage line
  instead of a clean zero. The count is additive and settles to zero
  once the final flush discloses the rows.
- Inventory gap subjects name the latest completed pass: the stop-time
  gap subject changed from `processes missed by every scan` to
  `processes missed by the latest scan`, with its reason text updated
  to match. Gap subjects are not a closed vocabulary, but scripts
  matching the old text must update.

### Known limitations

Known issues in 0.7.2 (details in [Known limitations in 0.7.2](docs/known-limitations.md#known-limitations-in-072)):

- [KI-01](docs/known-limitations.md#ki-01): calls into the p11-kit proxy may not be counted on some hosts.
- [KI-02](docs/known-limitations.md#ki-02): a wrapper module loaded at run time can show zero calls.
- [KI-03](docs/known-limitations.md#ki-03): a call can show as still running after a mid-call detach.
- [KI-04](docs/known-limitations.md#ki-04): Firefox client-certificate calls can be missing or incomplete under `run`.
- [KI-05](docs/known-limitations.md#ki-05): mechanism rows can be empty or incomplete.
- [KI-06](docs/known-limitations.md#ki-06): `inventory --system` can undercount a slow, long-running caller.
- [KI-07](docs/known-limitations.md#ki-07): per-caller operation counts need `--key-operations`.
- [KI-08](docs/known-limitations.md#ki-08): browsers started during `inventory --system` can be pid-only or missed.
- [KI-09](docs/known-limitations.md#ki-09): `sudo` and setuid programs cannot gain privilege inside `run`.
- [KI-11](docs/known-limitations.md#ki-11): short-lived Chromium can miss key rows under `--system --key-operations`.
- [KI-12](docs/known-limitations.md#ki-12): heavily threaded callers on a small host can lose events.
- [KI-13](docs/known-limitations.md#ki-13): slow virtual machines can miss overlapping short-lived children.
- [KI-14](docs/known-limitations.md#ki-14): Firefox RSA client-certificate rows can be lost.
- [KI-15](docs/known-limitations.md#ki-15): per-key coverage can stay low after an audit void.
- [KI-16](docs/known-limitations.md#ki-16): inventory memory still grows slowly with process churn.
- [KI-17](docs/known-limitations.md#ki-17): a late-loaded provider can attach late under churn.
- [KI-18](docs/known-limitations.md#ki-18): a key row can be lost when a process exits mid-call.
- [KI-19](docs/known-limitations.md#ki-19): getter-only manifests can show extra skips.
- [KI-20](docs/known-limitations.md#ki-20): a late record can be credited to the wrong process after pid reuse.
- [KI-21](docs/known-limitations.md#ki-21): calls completed just before stop can be missing on a very busy host.
- [KI-22](docs/known-limitations.md#ki-22): counters miss calls made while a probe is being attached.
- [KI-23](docs/known-limitations.md#ki-23): `--provider-info` can drop unreadable facts without naming them.
- [KI-24](docs/known-limitations.md#ki-24): default `run -- chromium` can miss the browser's own provider.
- [KI-25](docs/known-limitations.md#ki-25): a no-module Firefox run sometimes reports a first-use gap for an exited child.
- [KI-26](docs/known-limitations.md#ki-26): a no-delay Chromium run sometimes reports an unreadable post-scan.
- [KI-27](docs/known-limitations.md#ki-27): a folded key operation can lose its provider/application join.
- [KI-28](docs/known-limitations.md#ki-28): with the p11-kit proxy, some `run` captures can show zero calls.
- [KI-30](docs/known-limitations.md#ki-30): a client exit can turn `profile`/`trace` PARTIAL with exact counts.
- [KI-31](docs/known-limitations.md#ki-31): captures under provider-file churn can show zero calls.
- [KI-32](docs/known-limitations.md#ki-32): `departed_callers` can read children+1.
- [KI-33](docs/known-limitations.md#ki-33): `profile`/`trace` under `--cgroup` can show lossy observation gaps.
- [KI-34](docs/known-limitations.md#ki-34): a clean process exit can leave a counted discovery truncation.
- [KI-35](docs/known-limitations.md#ki-35): Firefox without a PKCS#11 module can read PARTIAL under `run`.
- [KI-36](docs/known-limitations.md#ki-36): a stop can drop the last inventory calls without counting them.
- [KI-37](docs/known-limitations.md#ki-37): `inventory diff` marks every user of a module changed when one caller folds.
- [KI-38](docs/known-limitations.md#ki-38): a cgroup capture reads PARTIAL when a process in the cgroup forks.
- [KI-39](docs/known-limitations.md#ki-39): an `inventory --system` run can end PARTIAL when processes exit before discovery finishes.
- [KI-40](docs/known-limitations.md#ki-40): the pin-omission check after a gap does work that grows with the capture and is not charged to the work budget.
- [KI-41](docs/known-limitations.md#ki-41): on kernels without time namespaces, loader-arm slot reuse and native per-caller binding are refused.
- [KI-42](docs/known-limitations.md#ki-42): a deferred loader re-arm that loses its generation files a permanent PARTIAL row.
- [KI-43](docs/known-limitations.md#ki-43): a process whose first scan is refused for changed mappings is never rescanned.
- [KI-44](docs/known-limitations.md#ki-44): a late process that reuses a freed slot is missing from the late-arrival count.
- [KI-45](docs/known-limitations.md#ki-45): `metrics --system` and `metrics --cgroup` read PARTIAL on a busy host.
- [KI-46](docs/known-limitations.md#ki-46): the prearm witness can keep its verdict and withhold the proof under heavy host load.
- [KI-47](docs/known-limitations.md#ki-47): a burst of short-lived processes on a busy host reads PARTIAL with exact counts for observed processes.

Other limits retained from earlier releases include:

- `run` member stops can still surface one `EINTR`.
- Unproven mid-scan exits still file skips while call counts stay exact.
- A mid-load plan rebuild can still lose first calls in its replace window;
  disclosing that window is planned for 0.8.0.
- Stub-pool provider manifests still cover one getter-call order.
- Silent stderr diagnostics in three cases remain planned for 0.9.
- Exact per-call rows above 6,250 key operations/s need the independent
  event reader, now planned for 0.9 (was 0.8.0).
- The live `--key-sizes` sentinel canary covers LP64 only; see the
  assurance limit in the
  [known limitations](docs/known-limitations.md#key-sizes-canary-lp64-only).

### Qualification of this release

The tag identity, hosted CI runs on the tagged commit, toolchain
versions, artifact hashes and the container digest are recorded here
after the tag is published; the release notes carry the draft
[verification record](docs/releases/v0.7.2.md#verification-record).

## [0.7.1] - 2026-11-17

### Added

- Getter-only manifests: a `p11scope-manifest/5` manifest may name just
  a provider's `C_GetFunctionList`, `C_GetInterface` and/or
  `C_GetInterfaceList` by file offset (new optional `getters` field,
  `surfaces: []`), for a program with a statically linked provider that
  `p11scope-discover` cannot load and that exports no PKCS#11 symbol.
  The observer hooks each getter's return, reads the table it hands out
  at run time and counts its calls under standard-layout names marked
  not proven (nothing is decoded); both getters together count
  a call reached through either table once. `scripts/getter-manifest.py`
  writes such a manifest from the program's own symbol table. Manifest
  trust checks are unchanged. Such captures name the window before the
  table attaches (`unprotected_live_windows`) and withhold attribution
  (layout not proved); see known limitations. The manifest's program
  object is also memory-scanned for file-backed tables (the `--module`
  search, without narrowing), so a process that fetched its table
  before the capture is counted too.
- `run` now observes short-lived descendants from their first call.
  With the pause chain armed (the default), a run member is briefly
  stopped the first time it maps an executable file the capture has
  not seen; the observer proves the file, attaches a provider's
  probes, and resumes it before that file's code runs, so even a
  descendant that cold-loads the provider is caught. Each distinct
  file costs one short stop for its first mapper (a hold that cannot
  attach within 1 s resumes the member and files the learned
  first-use gap row); a job-control shell in the run tree can see
  its child briefly stopped. Later mappers of a learned provider
  file attach by file identity. Measured: ten sequential SoftHSM
  workers observe 60 of 60 calls in 5 of 5 runs (0 before), and the
  pkcs11-check smoke suite under plain `run` reaches call recall
  1.0 (0.81 before). With `--pause never` (or when the kernel
  refuses the stop object) the first mapper's own early calls can
  still be missed and stay a named gap. If the observer dies, a
  small watchdog outside the run cgroup resumes stopped members
  (see known limitations).
- Detailed reports name each module's first complete attach instant:
  the new additive `evidence.discovery[].first_attached_at_ns` keeps
  the earliest attach stamp per endpoint across replaced probes (the
  existing `attached_at_ns` follows the current slots, so a probe
  replaced mid-capture moves it later), with per-endpoint
  `first_attach_points` showing each endpoint's window. Calls after
  it are observed unless another disclosed window says otherwise,
  except while probes are being swapped mid-load: a probe replaced
  mid-capture is briefly detached and reattached, and calls in that
  moment can be missed without a disclosed window (a known issue;
  a gapless replacement is planned for 0.8.0).
- Function rows that stay `unknown` now say why: every `functions[]`
  row whose names never resolved carries `unnamed_reasons`, sorted
  tokens from a closed vocabulary — `heuristic_table` (a scan-decoded
  table with no interface linkage, live return, manifest or export
  proof) or `selection_without_standard_proof` (a manifest table no
  exact v3 query proved). The key appears only on unknown rows, never
  null or empty; a proven name displaces both the label and its
  reasons, which survive plan rebuilds, slot reclaim and prune. The
  disclosure is additive (no new schema revision); consumers still
  accept its absence, since v3 documents written before 0.7.1 never
  carry it.
- Skipped discovery views now explain their retries: reports carry
  `discovery_retry_classes`, the per-class retry breakdown behind the
  generic `skipped` rows (`process-ended`, `maps-snapshot`,
  `object-missing`, `process-view`, `stale-view`, `other`), and
  verbose text names the dominant class beside the listing. The key
  appears only when a view was skipped and folded into the noise
  accumulator, never null, and never feeds verdicts by itself.

### Fixed

- A `--pid` capture whose target ends no longer reports a phantom
  `static probe coverage gap incomplete` when a probe it attached was
  later also claimed by another discovered module (for example a
  getter-only manifest's getter probe once the dlopened library's
  tables are scanned): the probe itself never changed, so its exit
  retirement is proven like any other.
- A call set aside just before a tracking interruption no longer stops
  per-key tracking: its observed call and return stay counted as a
  plain row without key identity, one named gap reports the lost
  per-key detail, and tracking continues.
- A call whose retained journal original can no longer be certified
  at its claim step (a replayed or duplicate row, an original removed
  by an image taint, or a tainted original still present) can now
  degrade instead of always ending per-key tracking, but only within
  strict limits. Per-key tracking continues only when all of the
  following hold: the call is a key use, an operation that neither
  creates, destroys nor rebinds objects, or an attribute read; its
  own observed return is success, a partial attribute result or an
  ordinary failure (a handle or session error, a pending return or
  a general or device error does not qualify); and its exact original is
  still unclaimed. The original is then disposed with the call. Every other
  case keeps the earlier fail-closed path where the next seal ends
  per-key tracking for that image with the named `claim_unmatched`
  gap: every other function (create, copy, generate, generate-pair,
  derive, unwrap, destroy, find including C_FindObjectsInit and
  C_FindObjectsFinal, set-attributes, key encapsulation and
  decapsulation, C_Initialize, and the session/login/finalize
  lifecycle), and an original that is already claimed or converted,
  carries a staged give-up, is reserved for plain counting, or has a
  bookkeeping disagreement. The degraded call itself stays a plain
  row with one counted gap that names its caller, and the gap names a
  void only when that exact original was recorded wiped by one. If
  the caller already had calls waiting for a seal, its feed falls
  back and names a second `joint_fallback_stashed_admission` gap.
- System and cgroup captures no longer file a `pid_descendant_gaps`
  gap for a tracked process that exits but lingers unreaped: a
  still-listed whole-group zombie (`Z` with no live threads) is the
  same ended generation, not a newcomer (was: re-marked on the next
  tick, then a prune gap at reap). A zombie leader with live workers
  still arrives as a newcomer: its calls are tracked when exactly one
  worker is alive, and with more than one live worker the process is
  counted as one named gap.
- Exits of pre-existing kernel threads in `discover_plan` captures no
  longer file a `pid_descendant_gaps` gap when they land before the
  first live-tick walk: initial discovery already listed them, so
  their exits are proved like walk-listed ones (was: unproved until
  first listed, one gap each).
- Captures no longer report a lossy observation when a process that
  used the provider exits while discovery is arming or hooking it: a
  thread group that has exited, or whose every thread is a zombie or
  already inside the kernel's exit path, can never call or load again,
  so its failed loader arm, missing loader context, or changed
  generation is the process ending, not a gap (was: an unbound
  `loader_discovery` context plus "discovery unavailable" skips). A
  refused memory scan, or a pin refused on the process's namespace,
  root or mappings, is excused only when the group was already in that
  state when its scan started. A process that was running at scan start
  and exits mid-scan keeps other refusals as gaps, but a memory-scan
  refusal that names the exit itself is counted quietly once the exit
  is proven (a held pidfd, a final exit, or `kill` answering `ESRCH`);
  unproven exits stay loud. Capture-wide budget stops, handle-budget
  waits and other skips always stay, and the same failures on a live
  process stay named gaps. A tick that
  stops only to finish cleaning up such ended processes no longer files
  a postponement gap either, and a tick deep-scan deferral is withdrawn
  at capture end once every deferred process was rescanned (it stays
  when any rescan is still owed, or when a rescan ran only after the
  process began exiting and excused a refusal).
- Kernel file-open learning under `--system` no longer reports lost
  learning on a healthy busy host: the group uses an unlimited kernel
  queue with an 8 MiB user-space backlog bound, the stop tail is
  decided from the measured queued-event count on both 24- and 32-byte
  kernels, FIFO opens and read errors no longer stall the drain, and
  negative-file ignore marks expire every 30 s. Any real overflow,
  parse or read loss is counted and attributed to its source.
- Provider objects are examined without a fixed object-size gate:
  large mapped providers are read through bounded progress windows
  instead of being refused by size, while crafted ELF header tables or
  spans beyond the window are refused with named gaps. A starved scan
  bracket keeps its already decoded modules and refused rows and names
  the ceiling plainly.
- `inventory --system --manifest` captures no longer starve late
  providers at thousands of endpoints. Library-handle pins for every
  lane now go through one bounded capture-owned table (1,000
  concurrent files) with a single acquire step, and count manifests
  reserve their rows before member scans; waits and refusals are
  named, one-shot runs name the terminal wait, and deferred learned
  candidates stay retryable.
- Per-key tracking re-arms after a transient refusal at the audit
  step, whether it strikes while a batch is being checked or right
  after, instead of stopping for the rest of the run. Re-arms are
  limited to 32 per rolling 2 minutes; a refusal at another step or
  past the limit still stops the lane, and the stop gap names the step
  and reason. Verbose output names the audit check and refusal code.
- Process generations are tracked apart more reliably: fork events
  carry the kernel timestamp, exit ties drop immediately with a
  counted outcome, a full exit-tap queue keeps the newest tap for a
  reused PID, and unmatched exits at the terminal drain drop counted
  instead of stalling it. Session numbering and retired-session
  labels survive a leader exit, a reopened handle prints its fresh
  label, and rows left by late events on exited processes are reaped.
- `--module` matching now checks every recorded path of a module and
  tolerates a ` (deleted)` suffix, so a replaced provider admitted
  from its still-mapped copy is not reported unmatched. An input that
  matches no mapped file is named in text and JSON
  (`unmatched_modules`) while the capture still exits 0, and a
  repeated `--system` is refused as a usage error.
- A pre-armed module no longer silently loses its attach instant
  when a named `--pid` original ends: when the retirement of an
  ended process deactivates a pre-arm declared slot that shares its
  attach group, the slot's real attach stamp is kept, so the module
  keeps its `attached_at_ns` and unobserved windows (was: null with
  no windows and no gap). Only the ended original's disturbed
  groups retire; kept slots outside them stay linked and active.
- A stale ingest no longer refuses a whole claim scan: an admission
  collected in a newer quantum than the supplied ingest, one
  without a collected origin, or one from another native domain is
  retained as a plain row with one counted caller-named gap, and
  the lane keeps capturing. The retained plain-row gap is counted
  whether or not any feed has entered per-key tracking yet.
- An owned `run` now finishes its initial arming and endpoint
  selection before the `p11scope: capturing: ` line (like `--pid`),
  so a child that waits for that line is counted from its first
  call with no post-ready window — including the counter
  `--select-endpoint` detail window, whose selection-time read used
  to happen only after the child was released. A child that calls
  without waiting can still leave early calls outside the window.
- Small output wording fixes: a CBOM conversion of a profile report
  without a scope note no longer doubles the scope word, the gap
  for a scan pid that exited before admission loses its doubled
  prefix and stale advice, the seal line follows the sealed lane,
  and the forwarding-layer closure line reads as a conditional.
- Calls through a stub-pool provider's versioned getters are no
  longer missed: the offline helper now mints the interface
  enumeration before the legacy table, so the manifest records the
  first-mint v3 slots (`C_GetInterfaceList`/`C_GetInterface`) that a
  workload's first getter call uses (was: mint 0 spent on the legacy
  table, first-mint v3 calls unattached). Static providers return the
  same tables whatever the order, so their manifests are unchanged.
  The reverse order stays a disclosed trade-off; see known limitations.
- Per-key rows survive provider load/unload churn: a module that
  leaves and returns keeps its key rows — module identity follows the
  verified file across pins, a returning exact table reoccupies its
  retired slots, and retired semantic and count-only generations are
  kept per key so a returning target revives with its history (was: a
  returning module could lose its key rows or file a migration gap).
- Slot reuse on repeated provider loads now keys on exact file
  identity, so churn on a busy host ends partially covered less
  often: a returning provider reoccupies its own retired slots
  one-to-one, in-place reuses never count against the capacity
  omission, and a new module that does not fit is omitted instead of
  displacing attached endpoints.
- The coverage line counts distinct files: a module with two records
  (an omission or refusal beside a capacity lowering) counts once, as
  not watched when either record refuses it (was: counted twice, once
  per record). The gaps listing still shows every record verbatim.
- On a busy host, the pre-arm witness no longer freezes draining
  exits and execs as `Pending` at deactivate time: their completions
  drain after the freeze (1 s bound, verdict-neutral), so a capture
  with no provider activity in the window no longer keeps a spurious
  pre-attach window. Each watched file's finalize verdict also prints
  on the diagnostics channel, telling a voided witness from a later
  proof failure.
- A process that exits in the middle of a scan no longer files a loud
  memory-scan refusal when its exit is proven: the refusal is counted
  quietly in the noise counters instead of appearing as a skip. Proof
  is strict — the held pidfd reports the group gone, the leader and
  every member are past user mode, or `kill` answers `ESRCH` — and
  anything else stays loud: a reused pid, an exec, live members, an
  unresolvable member walk, mapping changes, empty snapshots and every
  budget stop.
- Processes that exit while p11scope scans them no longer mark the
  capture partial: a large process shutting down mid-scan (for example
  Firefox or Thunderbird exiting) is re-checked once within a short
  shared wait, and only reported when it is still running afterwards.
  Genuinely live processes still report at once and never wait.
- Exits are named only on a proven whole-group proof: snapshots call
  a process exited only when its entire thread group is shown gone —
  members pinned through held task directories and re-validated, in
  TGID scope, with a final thread census closing the proof — so a
  recycled pid, a non-leader exec or a half-exited group is never
  mistaken for an exit. Memory failures stay loud until that proof
  lands, memory-open failures take the exited-scan path with a fresh
  proof instead of latching their verdict, exits the pin cannot see
  are named through emptied maps and zero-byte snapshots, and unproven
  exits and partial snapshots fail closed.
- On pre-6.8 kernels with overlayfs, a scan that arrives mid-run no
  longer splits a staged provider into a second pinned object: the
  scan pin merges into the kept pre-arm object when the pin-time
  self-mapping proof names the same file, so attached slots stay put
  instead of retiring and re-attaching about a second later while
  short-lived workers keep calling (was: exact-accounting failures
  with a replace witness on 6.6). Anything the proof does not cover
  keeps the split behavior.

### Changed

- Cgroup inventory passes reuse file-derived facts from the previous
  pass, keyed and pinned by file identity and change time: an
  unchanged large object is read once instead of every pass, changed
  files are re-read, and the single 64 MiB attempted-read window is
  shared across the pass.
- Inventory attach work continues on service ticks between passes (up
  to 64 Singles or 1,024 Multi entries per 10 ms) and the Multi pass
  bound rises to 32,768 entries, so large providers attach within a
  run. A stop, `--duration` deadline or cancelled collection prevents
  new extends, and the post-report Singles detach wait is stated as an
  upper bound.
- The deep-scan cap now counts user processes only for both inventory
  and profile/trace discovery, so kernel threads no longer push a host
  over it. `inventory --cgroup` pins at most 128 members per
  transaction, deep-scans 32 by default, and names a clamp gap when a
  larger cgroup exceeds one transaction.
- The default stderr no longer prints the routine instant cleanup
  receipt (`p11scope: cleanup completed, N/N links released, 0 s`);
  slow, partial or uncertain receipts and receipts after cleanup
  narrative still print, and `-v` or
  `P11SCOPE_CAPTURE_DIAGNOSTICS=1` restore every line.
- `doctor` recognizes Podman containers (`/run/.containerenv`),
  reports a capability set covered by `CAP_SYS_ADMIN` as sufficient,
  marks loader rows not applicable without `--pid`, and names the
  extra `DAC_OVERRIDE`, `CHOWN` and `FOWNER` grants needed for `-o`
  into a host-owned mount. A proven user namespace is named as the
  refusal cause instead of suggesting setcap or container grants.
- `--output-owner UID[:GID]` is now accepted by `-o` for root: it
  trusts an output directory owned by UID and hands the report to
  UID:GID (GID defaults to UID), for a container bind mount owned by
  the host user. Without the flag the existing untrusted-owner
  refusal is unchanged.
- Concise text output groups identical proxy-closure refusals once,
  counts operator exclusions in the empty heading and coverage,
  singularizes one-file headers, names module content in diff
  top-changed rows, words folded kernel-thread notes as examinations,
  and recommends `--manifest` only when observed calls could use one.
  `run` no longer promises a report when view opening degrades.
- `-v` captures print one `p11scope: memory {json}` line every 60 s
  and at the end, with per-structure sizes; reports stay
  byte-identical. The trace failing-caller roll-up keeps at most 4,096
  callers and folds the rest into a counted `(other callers)` row with
  an evidence gap.
- Capture diagnostics receipt each linked dynamic-export attach:
  `p11scope: dynamic export attached file_offset=0x… abi=…` prints for
  committed attaches, generation-lost-but-linked attaches and
  idempotent re-attaches alike (diagnostics only: `-v` or
  `P11SCOPE_CAPTURE_DIAGNOSTICS=1`). The line carries no identity —
  offset plus ABI cannot name a process, path or proof.

### Known limitations

- Getter-only manifests: a table found only through its getter
  attaches after the getter returned it, so the report always names
  that window and stays `PARTIAL`; names are not layout-proved (no
  mechanism decoding); a process that fetched a run-time-built table
  before the capture started is not counted, and is named when it never
  calls a hooked getter; under `--system`/`--cgroup` the program's exit
  reattaches its getter probes and names that short window.
  `inventory --manifest` refuses a manifest that names getters
  (inventory never hooks one); under `metrics`, a `C_GetInterface`
  getter is not hooked (a named gap), so calls reached only through
  its table are not counted.
- On a busy host, a long `inventory --system --key-operations`
  capture can stop recording key operations partway through; the
  report stays PARTIAL with exact counts and no lost calls. Since
  0.7.1 the lane continues past a transient interruption at the
  audit step, while a batch of calls is being checked or right after
  (up to 32 interruptions per rolling 2 minutes, named once with
  a count):
  processes already running keep exact call counts but lose
  per-key rows for the rest of the run, while processes started
  later are tracked. Refusals at other steps still stop the lane,
  with the step and the reason named. Rerun the capture when coverage
  matters.
- The v0.7.0 limits not fixed above still apply, including the
  late-provider admission delay under steady churn (newcomer-priority
  scheduling remains planned for 0.8.0), silent stderr diagnostics in
  three cases (different-user terminal, an extremely low open-files
  limit, a very slow reader), exact per-call rows above 6,250 key
  operations/s (the independent event reader remains planned for
  0.8.0), and a bound on RSS growth during very long system-wide
  captures (also planned for 0.8.0).
- `run` member stops interrupt the whole thread group briefly, so a
  blocking call without restart semantics (such as `epoll_wait` or a
  socket read under `SO_RCVTIMEO`) may return `EINTR` once after the
  resume. If the observer is killed, the run watchdog resumes stopped
  members; only a kill that takes the observer and the watchdog
  together, or a FUSE-backed provider whose server is itself a
  stopped member, can leave one stopped — recover with `kill -9` of
  the observer, or `SIGCONT` to the member. A suspended (Ctrl-Z)
  observer is not dead: a held member stays stopped until the
  observer runs again.
- On a busy host, a system-wide capture can still report a few skips
  when short-lived processes exit in the middle of a scan and the exit
  cannot be proven; when the provider is already attached, call counts
  stay exact and nothing is lost — the report still reads `PARTIAL`
  because those scans never completed. Exits the observer proves are
  counted quietly instead of filed as skips.
- A mid-load plan rebuild can lose first calls in its replace window:
  when a new worker's view arrives while the attach plan is still
  loading, the rebuilt plan replaces every probe (detach, then
  reattach; 33–59 ms measured), and calls entering in that window are
  lost without a disclosed gap row — the report carries only the
  replace evidence. The run-tree learned-provider cells (including
  short-lived descendants) trip this intermittently; rerunning the
  capture usually lands a clean run. Timing the interval and disclosing
  the window is planned for 0.8.0.
- On several kernels (seen on 6.6 and 7.3.1), `p11scope run` with many
  short-lived child processes can rarely (about 1 in 15–30 runs in our
  tests) miss a few seconds of calls without a gap row; a fix is
  planned for 0.8.0.
- Stub-pool provider manifests cover one getter-call order: since
  0.7.1 the manifest records the first-mint v3 slots
  (`C_GetInterfaceList`/`C_GetInterface`) because every measured
  p11-kit workload calls a v3 getter first. A workload that calls
  `C_GetFunctionList` first instead spends its first pool mint on the
  legacy table, so its second-table v3-only calls land on unrecorded
  stubs and stay unattached. Static providers are unaffected.

## [0.7.0] - 2026-11-13

### Added

- Kernel file-open learning under `--system` (`profile`/`trace`):
  providers loaded by one-shot tools are learned generically (any
  vendor, any path), listed with the program that first loaded them,
  and attached so later runs in the same capture are caught; the first
  use stays a named gap (`first_loaded_by`, `learned_*` evidence,
  `learned provider file` rows).
- `inventory --event-log -` streams the versioned JSONL event lines to
  stdout (same schema, never interleaved; the text summary moves to
  stderr), and `--event-interval <dur>` adds periodic `totals`
  snapshots to file and stdout streams alike.
- The observer image is published as `ghcr.io/mingulov/p11scope:<version>`
  on releases (see `RELEASING.md` step 7.4), built from the verified
  release tarball with licenses, notices and `RELEASE.json` inside, for
  one-host Docker use and the Kubernetes DaemonSet. Its
  entrypoint is now `p11scope`, so plain `docker run IMAGE <p11scope args>`
  reaches the observer; this changes behaviour for `docker run IMAGE`
  with in-cluster entry-script arguments (address the entry script by
  explicit name instead).
- Callers running under an interpreter carry an app label beside it:
  `python3 [backup.py]`, `java [app.jar]`.
- Callers show their launcher chain: one hop (`from backup.sh`) by
  default, up to four in `-v` and JSON (`launched_by`).
- Linux 7.4-rc2 joins the tested kernel matrix.
- A forwarding layer's whole table set is watched when the probe
  budget allows, so calls through pre-attach tables count and the
  layer's own calls separate from application calls.
- A container copy-up attributes both sides of the file: the witness-proven
  pre-copy-up lower file gets its own module row carrying
  `"layer": "pre_copy_up"` in JSON (`(file before copy-up)` in verbose
  text), so stale-mapping calls count on the lower edge.
- Failed calls explain themselves per caller: the trace tail carries
  a `CALLER ERROR REASONS` section naming each failing
  caller-and-function pair with its return codes and counts, and
  profile output explains per-function failures with CKR names.
- `p11scope inventory cbom input.json -o out.cdx.json` converts a
  saved inventory or profile report offline to a CycloneDX 1.6 bill
  of materials; it reads only the published JSON and captures
  nothing new.
- Short-lived tracking (`--track-short-lived`) now covers trace,
  metrics, pid and run captures, including the owned tree under
  `run`.
- Every `mechanisms[]` and `cgroups[].mechanisms[]` JSON row carries
  `name`: the `CKM_*` name when the id is a known standard or listed
  vendor mechanism, else null, never guessed.
- A documented least-privilege container recipe (no `--privileged`,
  no `CAP_SYS_ADMIN`): `--cap-drop ALL` plus `BPF`, `PERFMON`,
  `CHECKPOINT_RESTORE`, `SYS_PTRACE` and `DAC_READ_SEARCH` under the
  Docker default seccomp profile (Docker 24+) or the Kubernetes
  `RuntimeDefault` profile captures exactly like the shipped set,
  with `deploy/seccomp-p11scope.json` (vendored Docker default plus
  one `bpf()` allow) for older engines, custom daemon defaults and
  Kubernetes `Localhost` profiles. The shipped `SYS_ADMIN` default is
  unchanged.
- AppArmor-enforcing hosts get `deploy/apparmor-p11scope` (the Docker
  default profile plus one `ptrace (read, trace) peer=unconfined`
  rule), which captures the least-privilege matrix exactly without
  `apparmor=unconfined`; SELinux-enforcing hosts need no extra flag
  (`--pid=host` containers run as `spc_t`, zero AVCs; full-multiset
  exactness shown on the reference host 8/8 plus the Fedora five-cap
  twin, Fedora system-shipped 7/8 with one noise-only surplus leg),
  and Pod Security Admission keeps demanding the `privileged`
  level for both capability sets (measured denials name hostPID, the
  capabilities and the hostPath volume).
- Pid-scope captures name the program after an exec: when a `profile
  --pid` or `metrics --pid` target execs another program during the
  capture, the report keeps the attach-time program in
  `capture.caller.exe` and discloses the end-of-capture program in
  the new `capture.caller.exec_to_exe` field, and the text output
  names both programs. A transition is claimed only when the
  executable file identity changed between the two reads through one
  held descriptor (a rename or unlink alone claims nothing), and
  nothing is claimed when the end read cannot be tied to the target.
- A browser started after a background PKCS#11 process now gets
  per-key tracking: when its exact image binds within a bounded
  grace, its shed-taint lifts and tracking starts above the
  unattributed pre-bind calls. Images with a genuine contradiction,
  or proven only by another exec of the same process, stay refused.
- Per-key tracking now rules out LTO kernels on hosts without
  `/boot/config-*`: the check reads the running kernel's own
  `/proc/config.gz` first, then the boot file, then the modules
  tree's `.config` (only with a release proof). Arch and NixOS hosts
  are covered; a kernel whose LTO status cannot be verified still
  refuses. (New dependency: `flate2` for gzip decoding.)
- `inventory --system --key-operations` without `--manifest` shows
  per-key rows once the scan seal seats: longer captures seal with no
  flag, and `--cgroup` captures attempt the seal. Short runs that end
  first carry a `key operations unavailable` gap naming the seal state
  instead of the misleading `needs --manifest` line.
- Quiet Docker and `--cgroup` captures no longer report PARTIAL when
  post-ready completion attached only publication hooks: the window
  files a gap only when counting coverage was added. Scan-only
  captures with layout evidence now read COMPLETE instead of PARTIAL.
- Text output prints full provider paths with their container origins
  in ASCII-only text, so large-host inventories name the exact file;
  narrow cells keep the provider name visible.
- Verified linker-interposition forwards keep the standard-layout
  proof: a getter slot forwarded into another object stays count-only
  itself while own-object slots publish their mechanism names, so
  p11-kit-proxy interposition no longer refuses the whole table.
- File learning under `--system` marks through shadowing mounts and
  file binds, so providers under an overlay or a bind-mounted file are
  learned; automount triggers and device binds are skipped, and the
  mark pass is bounded so a hung mount cannot stall the capture.
- Discovery runs faster at scale: a lazily built raw-key index and
  by-ID pin lookup join more calls (scale cell: 14 of 16 passes vs
  12 of 14, 31% more joined calls), and cheaper bind (about 4x) and
  projection (about 2x) steps cut per-call cost.
- System-wide captures examine up to 1,024 user processes in detail
  (was 256), sharing one examination per exact library set, with a
  counted gap naming what was not examined; kernel threads never
  consume slots.
- Captures no longer hit the file-descriptor wall: the soft limit is
  raised at startup with a fixed reserve held back, and the reserve is
  sampled once per tick, failing open.
- Library-handle pressure waits and retries instead of dropping work
  (one scan pin per physical file, deferred handles retried first).
- Live discovery looks only at user processes, so kernel threads no
  longer cause "new processes pending" skips on busy hosts.

### Changed

- Detailed per-call capture now plans 2,112 attach slots (was 512), so a
  busy desktop watches every provider — including Firefox's `libsoftokn3.so`
  and `p11-kit-trust.so` — instead of refusing them for slots. The wider
  profile costs about 5.7 MiB more locked kernel memory at 12 CPUs (about
  7.5 MB of per-CPU counters in all). `--no-default-features` still builds
  the 512-slot comparison profile. Counter modes ship in the wide build
  on their fixed bank geometry, and the production journal ships at the
  wide Detailed geometry.
- Retired attach slots are reused once their occupant is gone and its
  counts are final: a provider that leaves and returns reoccupies its own
  slots, so process churn no longer burns the lifetime budget. A provider
  that still does not fit whole attaches its most important functions with
  a named `(provider_partial)` gap instead of being refused whole, small
  providers decide first within their class, and whole capacity refusals
  are named in the default output, not just `-v`.
- The lifetime identity budget is **262,144 tickets per capture** (was
  16,384): system-wide captures on busy hosts stay sighted for hours
  instead of minutes (about 3.6 hours at 20 new processes/s). Tickets
  are still never reused; a spent budget is still disclosed with counts
  on every surface (`identity_budget_exhausted`, `identity_unavailable`).
  Packing trade-off: the identity cookie now packs 262,144-valued tickets
  with 44-bit incarnations (was 16,384-valued tickets with 48-bit
  incarnations); 2^44 incarnations per ticket is not reachable in practice.
- The semantic-state key budget is **262,144 keys per capture** (was
  16,384): churn-heavy nodes keep per-pod attribution (a kind churn
  cell admitted only 98 of 451 pods before). Live-state keys (open
  sessions, active ops, find state, per-process pseudonym counters)
  are returned to the budget where their entries are removed, so
  short-lived churn cannot spend it; report rows stay kept and stay
  counted. The enforced limit is now named in the report itself
  (`evidence.semantic_key_budget` in JSON, the spent budget beside
  the verbose session-tracking gaps), and refusals still count in
  `semantic_state_drops`.
- The default EVENTS ring is 32 MiB (was 4 MiB) for `profile`, `trace`
  and `run` in profile and trace modes, and the key-operations (Joint)
  lane's ring is 32 MiB (was 16 MiB). `--mode metrics` (with or without
  `--counter-mode`) writes no per-call records and keeps 4 MiB. The 4 MiB ring held about 21 ms of records at the fastest
  measured call rate and could overflow during a short drain gap on a
  fast host; 32 MiB holds about 170 ms there and about 470 ms at 190,000
  calls/s. It costs about 29 MB more locked kernel memory per capture
  (about 34 MB in all; one ring per capture, shared by all CPUs) in
  the per-call modes.
  `--ring-bytes` still accepts 4K to 64M, and `--help` now states the
  default.
- When a run's command exits with a full ring, the final drain of its
  remaining events gets more time (it now grows with the ring's
  contents), and if it still runs out of time the report is published
  with a stderr line `root_tail_incomplete: deadline; remaining=N`
  instead of the run failing without a report. The remaining events are
  still counted.
- The Kubernetes DaemonSet's memory request is now 128Mi (was 64Mi):
  each concurrent capture holds about 34 MB of ring memory.
- `p11scope run` now pauses by default (`--pause auto`): a first run
  holds the child at loader hits until its probes attach, so early
  calls are counted instead of missed. `--pause never` stays available
  for runs that must not delay the child, and an `auto` pause that
  cannot start degrades to an unpaused run with a named gap instead of
  failing the child.
- Killing the observer with SIGKILL during a paused `run` writes no
  report (no handler can run); a child the pause held stopped resumes
  when the observer dies, through its SIGCONT parent-death signal (see
  `docs/usage.md` and `docs/known-limitations.md`).
- A stop that lands inside an active `auto` pause cycle now ends the
  run by signal with its report instead of a `pause coordination
  cancelled` error; the cancelled attempt counts one partial.
- Empty captures explain themselves instead of showing a bare empty
  view: the concise gaps block ranks count-explaining gaps first, the
  limits line says "recorded, 0 attached" for scan-only inventories,
  and discovery stops read as discovery events, never file counts.
- A stopped pass-0 collection is kept as scan-only inventory under
  every scope (`--pid`/`--system`/`--cgroup`) (modules and callers
  shown, counts not attached) instead of being discarded.
- On hosts without usable `uprobe_multi`, `inventory --system` and
  `inventory --cgroup` with the default `--capture auto` now exit 0 with
  a PARTIAL scan report carrying the `native usage feed unavailable` gap
  (was: exit 1 with no report).
- Under `run`, an exhausted `--max-events` budget hands a live child back
  running and exits 0 (was: the child was terminated and the run exited
  143); the report carries the truncation marker. A capture error
  likewise hands a live child back running instead of killing it, still
  exiting 1 with the error and the surviving PID on stderr.
- Under `run`, an expired `--duration` whose pause cleanup failed now
  resumes and hands the live child back instead of killing it (unless
  `--kill-on-timeout` was given), exiting 1 with the cleanup error and the
  surviving PID on stderr.
- A `run` whose `--pause always` cycle is refused keeps its report:
  the sealed report names the refused pause instead of the run
  failing without one.
- Every observed mechanism id is shown with its counts: standard ids
  and 53 listed vendor ids (NSS, CloudHSM, YubiHSM, Luna) keep their
  `CKM_*` names as a display-only layer over the generic per-number
  counts, other ids at or above `0x80000000` show as
  `vendor-defined 0x…` with the exact number, and other unknown ids
  show as `unknown 0x…`. Previously only standard ids and a fixed
  list of NSS vendor ids were named and anything else showed as a
  bare number. The per-id table holds 256 distinct ids per capture;
  further observations shed into the named
  `evidence.mechanism_id_overflow` count and force `PARTIAL`, never
  silently.
- Known vendor mechanism ids resolve display-only `CKM_*` names over
  the generic per-number counts: 41 NSS ids plus 6 CloudHSM, 4 Luna
  and 2 YubiHSM ids. Removing the name table would change only the
  displayed name, never counts, publication or row presence.

### Fixed

- `inventory --system` binds usage on hosts with many endpoints (was:
  zero rows with `not_attached`).
- stdout/stderr keep working under sudo with the tightened kept
  capability set.
- The empty-report heading names refused providers ("none attached (N
  found, refused)") instead of claiming "no modules discovered" beside
  the stderr refusal line; a proxy closure still awaiting publication
  keeps the nothing-discovered heading.
- The nested-capture refusal says "no countable modules" instead of
  "found no PKCS#11 modules", and the discovery-stop hint lists stop
  reasons without repeating the subject.
- A scoped (`--cgroup`) capture on an overlay filesystem publishes
  the scan-found module as PARTIAL with its named gap when the
  file-identity witness is unavailable (was: the module was refused
  and the capture could show no countable endpoints).
- Transient admission-deferral scan refusals settle when the endpoint
  is admitted instead of staying refused (was: up to 2 endpoints
  reported as refused at very high call rates).
- A nested observer's `--system` capture starts on an idle node and keeps
  watching — an empty run reports PARTIAL with the `pid_namespace` cause
  until providers appear, then counts them — instead of refusing with
  `pid-namespace-mismatch` when zero modules are mapped at start.
- A nested capture that sees only its own container (`docker run`
  without `--pid=host`) warns at start and in the report ("only this
  container is visible; run with --pid=host to see the host") instead
  of silently covering the container alone. Views with other processes
  visible (kind nodes) are unchanged.
- `doctor` on the static release build samples the host's loader facts
  from init when the observer itself is statically linked, instead of
  warning that the loader is unbound on every host.
- A stalled stderr no longer stalls the capture: diagnostics shed
  with counts instead of blocking when stderr is a full pipe or
  terminal, and a capture with no free file descriptor still prints
  its refusal instead of exiting silently.
- System-wide captures no longer count kernel-thread exits as lost
  processes, retry loader attaches blocked by a racing exit, replace
  stale thread-ID entries when the loader binds, and disclose failed
  cleanup detaches as named gaps instead of dropping them.
- Guest and cgroup captures classify stopped and refused work
  correctly: returns that predate continuity are not counted, failed
  retirements count as unmatched, and retired refused joins count as
  semantic instead of unmatched.
- A stale manifest grants no semantic authority: replacement tables
  lend names only, never semantics, and non-standard, disagreeing or
  forged replacements stay count-only.
- System-wide runs no longer count p11scope's own short-lived
  self-check helper as a pending process.

### Corrections

- In v0.6.0, keys created during the capture that never got a
  label were summarised instead of listed: re-measured 2026-11-10
  on a 5-vCPU Fedora host (kernel 7.2.9, SoftHSM 2.7.0-rc1), the
  published v0.6.0, rc-5 and rc-8 all show 0 per-key rows at 6,250
  calls/s for 60 s. v0.7.0 lists such keys as per-key rows labelled
  `unknown`: on the development host at 6,250 calls/s for 60 s the
  cell shows one row with 187,499 started / 187,499 completed.
  Reruns on the remaining hosts are pending.
  On small VMs where hook events are missed, the affected key stays
  unattributable for the rest of the capture with a named gap;
  plain-path counts stay exact.
  See [Key-tracking rate ceiling](docs/known-limitations.md#key-tracking-rate-ceiling).
- In v0.6.0, a long `--system` capture on a host that starts and
  ends many processes used growing observer memory (about 1.2 GB for
  an hour on a busy host). v0.7.0 caps the capture file caches and
  restores the scan pin layer on every live rebind instead of
  stacking it: 15-minute churn soaks stay flat at 368 MB peak
  (VmHWM) on the musl static observer and 322 MB on glibc.
  See [Observer memory grows under heavy process churn](docs/known-limitations.md#observer-memory-grows-under-heavy-process-churn);
  bounded memory is planned for 0.8.0.

### Known limitations

The v0.7.0 limits live in
[docs/known-limitations.md](docs/known-limitations.md#known-limitations-in-070).

- A manifest capture watching around four thousand endpoints or more
  could shed calls with exact counted causes while per-endpoint detail
  stayed empty, and the run could exit nonzero. This was a known bug in
  v0.7.0, not a host problem; it is fixed in 0.7.1.
- On a busy host, a multi-threaded program that exits during a
  `--system` capture may be counted as one lost library-load link
  (`task_uprobe_link_losses`); the count errs on the side of reporting
  a loss. Planned for a later release.
- Above about 6,000 key operations per second, per-key rows can
  arrive seconds late and part of a window shows as exact named
  counts instead of per-call rows. Exact per-call rows past 6,250/s
  wait for the event reader planned for 0.8.0.
- A one-shot tool's first use of a provider no running program holds
  is still missed under `--system`; later runs in the same capture are
  caught by kernel file-open learning. Pass `--prearm-module PATH`
  for a known provider file when first-run coverage matters.
- Diagnostics on stderr can be lost silently in three cases:
  p11scope running as a different user than the owner of the terminal
  or pipe it writes to, an extremely low open-files limit (about 4)
  with stdout redirected and stderr a pipe, and a very slow stderr
  reader (some lines dropped without a count). Capture data and the
  report file are unaffected; fixes are planned for 0.8.0.
- On a busy host, a long `inventory --system --key-operations`
  capture could stop recording key operations partway through; the
  report stays PARTIAL with exact counts and no lost calls. Rerun
  the capture when coverage matters. The lane continues past
  transient audit-step interruptions since 0.7.1; see the 0.7.1
  limitations.

### Qualification of this release

The full qualification facts live in the [verification
record](docs/releases/v0.7.0.md#verification-record). The
final-candidate gate:

| Check | Measured result |
| --- | --- |
| Final candidate (source `00147d894`) | `ci.yml` ([43462011892](https://github.com/mingulov/p11scope/actions/runs/43462011892)), `privileged-tests.yml` ([43462011701](https://github.com/mingulov/p11scope/actions/runs/43462011701)) and `bpf-kernels.yml` ([43462011694](https://github.com/mingulov/p11scope/actions/runs/43462011694)) green on the exact candidate source (privileged needed a second attempt for one guest cell after a runner KVM-permission setup failure); `package-preview.yml` ([43472492183](https://github.com/mingulov/p11scope/actions/runs/43472492183), capture_mode=both) green including install-test and attest; `container-publish.yml` ([43477455945](https://github.com/mingulov/p11scope/actions/runs/43477455945)) green. Result: QUALIFIED. |

## [0.6.0] - 2026-11-06

v0.6.0 answers "which application used which key, and how": inventory
captures gain opt-in live key operations with per-category counts, and a
counter capture can promote one endpoint to full detail while the rest
stays aggregate. It also runs on newer kernels, proves more provider
tables complete instead of calling them PARTIAL, and hardens large
system scans and short `run` captures.

Live capture still requires a Linux x86-64 host with usable
`uprobe_multi` load and self-link capability under the current
credentials, normally Linux 6.6+ or a working backport (the same gate as
v0.5.0). Help, version, inspect, discovery, saved report read/diff and
genuine `inventory --capture scan` remain usable without the live gate.
User-facing limits live in
[docs/known-limitations.md](docs/known-limitations.md#known-limitations-in-060).

### Added

- `p11scope inventory --key-operations` opts in to live per-key tracking
  (default off; needs `--capture auto` or `native`). No manifest is
  needed when the tables qualify by standard interface linkage, an
  observed live function-list return, or a scan-proved sole complete
  table; anything else needs a rerun with `--manifest`. Ordinary builds
  now carry the journal and
  the birth marker, so no special build is needed; `P11SCOPE_JOURNAL=0`
  or `P11SCOPE_BIRTH_MARKER=0` builds without them. When rows populate,
  the snapshot carries a summary such as `key operations: rev 1
  populated; 1 session, 3 objects; sign 1 completed, 0 returned errors,
  2 active operations`, and the JSON report carries the per-session,
  per-object and per-category rows under `object_observations`. Attaching to an
  already-running process works: rows cover operations that start after
  the attach, earlier operations are counted in named gaps, and a key
  first seen before the attach reads `type unknown (not established
  while observed)`, never dropped. Starting the observer first also
  works, and
  no restart is needed either way. Views never stop as a whole:
  operations the observer cannot attribute with certainty are counted
  in named `not attributed` reasons instead of ending tracking; see
  [known limitations](docs/known-limitations.md#known-limitations-in-060).
- `--select-endpoint <FUNCTION>` names one endpoint function (for example
  `C_Sign`) for full detail while a `profile` metrics capture and a `run`
  metrics capture with `--counter-mode` keep counting everything else in the aggregate.
  Only `--pid` and owned-`run` scopes resolve; `--cgroup` and `--system`
  refuse by name. The name resolves once at start, the attempt is
  recorded in the report's additive `selected_detail` evidence object,
  and aggregate and detail counts are never summed.
- Repeatable `--exclude-module <path-or-name>` for `inspect`, `run`,
  `profile`, `trace` and `inventory` in every scope: the opposite of
  `--module`. Discovery stays automatic, except excluded files get no
  probes and use no slots. A full path excludes exactly that file by
  identity (a different file at the same path elsewhere is not
  excluded); a bare name excludes every file with that file name or ELF
  soname. Excluded files are listed as "excluded by you" (never
  silent), and the rest of the capture can still be `exact`. A
  `--prearm-module` or `--manifest` input that matches an exclusion is
  refused at startup (exit 2).
- Provider tables whose readable prefix is proven complete are reported
  with a full walk instead of PARTIAL. A 68-entry legacy table stamped
  PKCS#11 3.0-3.2 (such as SoftHSM 2.7, which reports 3.2) now reads
  complete on the discovery, manifest and inventory paths when every
  readable word checks out; when the proof fails, the report stays
  honestly PARTIAL. The `pkcs11-types`/`pkcs11-module` crates move from
  the pinned Git revision to the crates.io 0.2.3 release; the approved
  mechanism union grows from 463 to 465 entries (two proposed 3.3
  external-mu registrations).
- 7.3 support: live capture resolves the 7.3 exec-release hook (the
  `exec_mmap` exit) and the 7-argument `copy_vma` from host BTF, and the
  BPF kernel matrix loads every program on 7.3.1. A kernel whose hook
  shapes match none of the known prototypes refuses the hooks by name.
- Native inventory captures now report kernel event-ring loss. The
  report's `observation.semantic_capture.events_lost` holds the
  cumulative total, the `semantic calls:` stop line carries the same
  total as `lost`, and a `native capture events lost` gap names the
  loss. If the kernel's loss counter cannot be read, the report carries
  a `native capture events loss unknown` gap instead, and the count
  catches up on the next successful read.
- A same-address unload and reload between two scans is now disclosed
  instead of silent: the inventory report carries an additive
  `instance_reload_not_excluded` object with the module and instance
  references and the two counts. A finalize/initialize cycle inside one
  load still reads as one instance.
- A provider that loads while the capture stops is no longer dropped
  silently: the report names the newcomer in a gap, on both the live
  discovery path and `inventory --system`.
- With `--track-short-lived`, short-lived exits carry exit-time
  mapping verdicts: at exit the kernel reports the watched-provider
  slots it had recorded for the process, published as a
  `gap_exit_mappings` split beside `pid_descendant_gaps`. `mapped`
  means a slot named a watched provider file with no disqualifying
  refusal; everything else reads `unknown`. There is no "did not map"
  claim.
- Inventory pre-arm inputs are now pinned and reported: `prearm[]`
  carries one interval row per `--prearm-module` input with its watch
  state. A quiet pre-armed interval is a stated watch interval, not
  proven-exact coverage, except on an owned `run` that meets the proven
  bound.
- `p11scope run --user <name|uid>` (root only, like `strace -u`) starts
  the command as that account instead of the sudo invoker, with its
  supplementary groups from the account database (glibc may return only
  the primary group) and home environment (`HOME`/`USER`/`LOGNAME`/
  `SHELL` from its passwd entry, `XDG_RUNTIME_DIR` when
  `/run/user/<uid>` is provably its own (otherwise unset), `MAIL`
  dropped). Only `root` or `0` select uid 0; any other name or spelling
  resolving to uid 0 is refused as an unknown account. Without root,
  for an unknown account, when its group list cannot be resolved, or for
  a set-id observer it refuses with a plain message (exit 2) before
  anything starts; `-v` prints `running <cmd> as <user> (uid <uid>)`.
  The default is unchanged: under sudo the invoker, otherwise the
  observer itself.

### Changed

- An owned `run` child inherits the observer's environment unchanged
  (replacing the 0.5.x small allowlist), so the workload behaves as
  without p11scope. Only p11scope's own control inputs are withheld by
  name — the whole `SUDO_*` namespace and `P11SCOPE_*` — with one
  stderr line under -v naming them; apart from PATH, used to find CMD,
  values of inherited variables are never inspected or logged. Note sudo
  itself resets the environment first (pass application variables with
  `sudo --preserve-env=NAME` or as `env NAME=value ...` after the `--`),
  while anything exported in a root shell now reaches the unprivileged child.

- Terminal text is concise by default on every user-facing command
  (`inspect`, `inventory`, `profile`, `run`): the main results, one
  coverage status line, and a `run with -v for details` hint.
  `-v` / `--verbose` shows the full detail (every gap and reason,
  evidence, per-slot data, timing) plus informational stderr notes, and
  `--quiet` prints only the summary head. `--json` and `-o` are always
  complete. Default gap names are plain words; the machine names stay in
  JSON, and in `-v` beside the plain words. Informational stderr notes
  are suppressed by default; errors, actionable warnings, and the
  one-line readiness/outcome signals stay.
- Births under `--pid` are bound to the target's kernel start time, not
  the PID number, so a later process reusing the same PID gains no
  marker row or charge. Lifecycle records stay admitted by PID number by
  design; the consumer demotes stale ones.
- Startup checks the return-probe hazard with a small self-probe program
  instead of the full capture object, so the full object is verified
  once per start.
- Ring sizes grow where measured loss required it: the inventory
  lifecycle ring is 8 MiB, and captures with the key-operations lane
  load a 16 MiB event ring (12 MiB more locked kernel memory than the
  4 MiB default, about 1.9 s of 10,000 calls/s between reads). Costs are
  disclosed in the operator's guide.
- The forwarding layer (such as the p11-kit proxy) never crowds out
  real providers: it is admitted by what it publishes — only tables
  the application actually received attach, taking no heuristic
  slots. Calls it forwards are counted at the attached backend
  providers, named with counts on the gap line; calls the layer
  answered itself, including its errors, appear only on the separate
  forwarding line, and one layer call that reaches several providers
  counts at each. When nothing is published yet, a named gap says so
  and the capture continues; an operator-named layer keeps a
  reserve-capped prefix for the remote-client case. Under inventory,
  counter and broad admission a closure array that does not fit whole
  is refused whole with its demand stated. A real provider that still
  does not fit is admitted on the leading prefix that fits, with a
  named partial gap, and refused whole only when not even its
  strongest table fits.
- Inventory's endpoint budget rises to a 32768 default and a 131072
  maximum (`--max-endpoints`, 1–131072), so a host with several
  p11-kit copies (about 20K endpoints) is covered by
  `inventory --system` with no flag. The raise is measured on
  uprobe_multi hosts; Detailed's 512-slot budget and the counter
  modes' 8192 planner ceiling are unchanged.
- A discovery pass that cannot yet scan a caller (usually one with no
  observed call yet) now reports a `semantic admission deferred` note
  instead of a refusal: tracking starts at a later pass and waiting
  calls are counted. Calls past the 1,024-call waiting queue, or from
  callers never admitted, are still shed and reported as loss.

### Fixed

- `doctor` no longer spends minutes test-loading capture programs on
  kernels without uprobe_multi (for example Linux 6.1, where it took
  about 4 minutes). Live capture refuses there anyway, so those checks
  now read `skipped: this check loads capture programs, which need
  uprobe-multi` and the verdict stays capture unavailable.
- DONTUNMAP moves missed on kernels with the 6-argument copy_vma are now
  tracked (this affected 0.5.0 on 6.18.58 and current 6.6/6.12/7.2
  stable heads). The move hook read a fixed argument slot, so an
  `MREMAP_DONTUNMAP` move of a watched provider mapping went unnoticed;
  it now reads the returned mapping on every `copy_vma` shape.
- The Detailed capture object loads on Linux 7.4-rc1. Two intentional
  upstream verifier changes (new return-value checks and widened loop
  analysis) had refused it; the object is restructured without changing
  what it captures, which also cut verifier load substantially on 6.6
  through 7.3.
- Aimed captures admit first-come with no shared-scope reserve: `--pid`,
  or `--module` naming the providers to capture, admits in discovery
  order, while unaimed system/cgroup captures keep the reserve for late
  providers. Previously, under the old 8,192-endpoint ceiling, an aimed
  capture stalled at the 6,144 heuristic ceiling.
- `inspect --system --module` mirrors capture admission: an aimed
  inspection admits first-come (an over-budget provider admits its
  strongest prefix with the spill disclosed) instead of refusing whole
  modules at the shared reserve.
- Short `run` captures usually report full coverage now: the first stop
  sample waits until the child is seen stopped, and threads born after
  the pause are dated against the last provider-hook attach. OpenSC
  `--pause auto` runs report full coverage in quiet testing (50/50 on
  Fedora); occasional partials under heavy load stay disclosed.
- On busy hosts, skipped mapping hooks no longer stop counting for good:
  each skip raises a new fault era, calls across the skip are shed with
  counts and a named cause, and key operations the observer cannot
  attribute with certainty are counted in named `not attributed`
  reasons while exact rows continue for the rest.
- An owned `run` child that exits in the window no longer always voids
  the selected-endpoint detail: exits the observer can tie to the ended
  process count as exit-only and the detail renders the calls made
  before the exit. A short child that loads and exits at once can still
  void intermittently (about 1 in 10 runs locally); see known
  limitations.
- A refused attach slot no longer risks its neighbors: the slot is
  quarantined with its detach reason while unrelated slots keep
  admitting.
- An oversized mechanism approval union publishes its official-first
  subset and counts the rest, instead of refusing the capture.
- One bad `--manifest` object or `--prearm-module` path gaps only
  itself with a named reason; the capture keeps its good inputs and
  reads `PARTIAL` instead of aborting.
- A live discovery-ring failure keeps the prefix already pulled and
  gaps the rest, instead of dropping the tick.
- A stale rebuild the new scan cannot cover gaps with a named reason
  instead of aborting.
- `run --pause always` collects unpaused with a named gap when the arm
  fails, instead of failing the run.
- `sudo p11scope run -- tool` starts `tool` as the invoking user with
  the invoker's supplementary groups and home environment, as if the
  user had run it directly: groups come from the account database
  (glibc may return only the primary group; HSM and device-group
  providers keep working), `HOME`/`USER`/`LOGNAME`/`SHELL` from the
  invoker's passwd entry, and `XDG_RUNTIME_DIR` from `/run/user/<uid>`
  when that directory exists and is owned by the invoker (otherwise
  unset). The child keeps `no_new_privs` with clear capabilities. New
  `-v`/`--verbose` flag for `run` prints the restored identity as
  `running <cmd> as <user> (uid <uid>) (groups and home restored)`;
  without it `run` stays quiet about the identity. An account the
  observer cannot resolve refuses with a plain message before anything
  starts (DR-56).

### Known limitations

The v0.6.0 limits live in
[docs/known-limitations.md](docs/known-limitations.md#known-limitations-in-060).
Known issues in this release. Rate, latency and start-up figures below
were measured on the integration lane (see Qualification for the source
SHA behind each check the release rounds re-measured):

- Key operations sustain 6,250 calls/s for 60 s with exact rows; plain
  counts stay exact at 10,000 calls/s. 10,000 calls/s sustained for key
  operations is planned for 0.7.0.
- Key-operation rows lag their calls: p99 about 1.6-1.9 s against the
  1.5 s target.
- Key-operation tracking may not start in about 1 in 4 runs; plain
  counts are unaffected and a named gap says so.
- On busy hosts, skipped kernel mapping hooks shed counted calls and
  count unattributable key operations in named `not attributed`
  reasons.
- A foreign call still in flight at the seal is counted in named `not
  attributed` reasons; exact per-key rows continue for operations the
  observer can attribute with certainty.
- Past 16,448 refused processes, new untracked callers keep the plain
  per-call view with a named reason (about 14 hours at one new
  foreign client every 3 s).
- About 0.5% of `run` captures on overloaded hosts miss startup
  entirely and report incomplete with a named cause; never a wrong
  count.
- A child process can use a provider before it is watched; affected
  runs are marked incomplete.
- Container providers carry named unproven cases (multi-node clusters,
  CRI-O and the cgroupfs driver are not exercised).
- The overlay-identity witness proves up to 8 refused callers per scan
  and per pass; past the budget, callers take turns across passes
  while the rest keep the named `original_file_unproven` loss.
- Strict speed claims apply only on 6.6+ kernels with uprobe_multi;
  older kernels stay correct and finite, not fast.
- Per-key rows cover operations that start after the attach; earlier
  operations are counted in named gaps, and a key first seen before
  the attach reads `type unknown (not established while observed)`.
  No restart is needed: attaching to an already-running application
  and starting the observer first both work.
- Counts through the p11-kit proxy can include the backend's own
  internal calls and miss calls made before the attach; direct
  providers are exact.
- The key-operations reason can latch `authority_lost` ("per-key
  tracking stopped") while exact rows continue; read the rows and
  the `not attributed` counts.
- `inventory --pid` misses a short-lived caller's use; its calls
  fold to the module as unattributed use. `profile --pid` binds
  the same flow per caller.
- `run` (and `profile --pid`) observe exactly the started command,
  never its descendants. Multi-process workloads need `inventory --system`;
  `--cgroup` scope also admits them.

### Qualification of this release

The following scoped checks qualify the release candidate. Each row
names the source SHA it was measured on; SHAs differ because each
round measured on its own tip. The last row is the final-candidate gate:

| Check | Measured result |
| --- | --- |
| Privileged library campaign and quiet pressure set on Fedora 7.2.9 (source `762b289d7`, RC round 2) | Campaign 211/214: the 3 reds pin text RC2 intentionally changed (concise renderer), capture healthy in all three; pressure 5/5 under quiet exclusive; earlier reds closed except the `inventory --pid` one-shot shape, which stays a known issue (see Known limitations). |
| Strict browser cells and demo rehearsal on Fedora 7.2.9 (source `762b289d7`) | 48/48 strict browser cells; demo 4/4 in both orders (Firefox and Chromium) at the exact 60 s task command; an earlier rehearsal miss root-caused to the rehearsal script on `40808c51e` (script fix, no product change). |
| SoftHSM and Kryoptic sign flows on Fedora 7.2.9 (source `762b289d7`) | `run` and `profile --pid` PASS on both providers; the `inventory --pid` one-shot shape is a known issue (see Known limitations). |
| Guest kernel matrix CLI and inventory on 6.6.157, 6.12.111, 6.18.58, 7.0.14 and 7.3.1 (sources `762b289d7`, `324ac067f`) | CLI 23 pass, 0 fail, 1 nonqualifying, 5 expected-fail on every kernel with byte-identical summaries; inventory overlay+cap FAIL systematic on `762b289d7` (predates the overlay-witness fix), PASS on all 5 kernels on `324ac067f` (RC round 3). |
| Local release gates (sources `e2fd74b67`, `762b289d7`, `08906062e`, RC rounds 1-3) | fmt, check and clippy green; main library suite 7988/8129/8213 passed with 0 failed; `artifact_contracts` 202/202/202; Python suites 122/122; privileged no-route collect cell PASS. |
| Hosted CI on the round tips | `ci`, `privileged-tests` and `bpf-kernels` runs queued per round and not awaited there (round 3: 42235605621, 42235605493, 42235605637 on `08906062e`); round-2 CI on `762b289d7` failed all three workflows in areas the rounds never touched, triaged in the CI lane. The binding CI record is the final-candidate gate below. |
| Final candidate (source `a29f3c7fa`, RC round 6) | `ci.yml` ([42378274697](https://github.com/mingulov/p11scope/actions/runs/42378274697)), `privileged-tests.yml` ([42378274819](https://github.com/mingulov/p11scope/actions/runs/42378274819)) and `bpf-kernels.yml` ([42378274784](https://github.com/mingulov/p11scope/actions/runs/42378274784)) green on the exact candidate source; `package-preview.yml` ([42382646860](https://github.com/mingulov/p11scope/actions/runs/42382646860), capture_mode=both) green including install-test and attest. Result: QUALIFIED. |

The full privacy matrix and extracted-package recipient checks are separate
release gates. The limitation disclosures above also apply to successful
captures.

## [0.5.0]

Live capture requires a Linux x86-64 host with usable `uprobe_multi` load and
self-link capability under the current credentials, normally Linux 6.6+ or a
working backport. Capability is tested, never admitted by version. Missing
capability refuses with `uprobe-multi-required` before capture, output changes
or a user workload starts, including explicit `--attach-backend singles`.
Safe scoped Singles remains available on eligible hosts; PID Multi additionally
requires a proven kernel PID filter. Help, version, inspect, discovery, saved
report read/diff and genuine `inventory --capture scan` remain usable without
the live gate. Non-Multi live support may be reconsidered around 0.9.x; no
release commitment is made.

v0.5.0: official release builds read object attributes by default (FULL),
with the P0 build staying an explicit option. Text inventory snapshots
carry a `key operations:` summary line, over-budget inventory plans name
`--max-endpoints`, `--counter-mode` selections aggregate in the kernel
on eligible LP64 hosts. Discovery handles kernel threads and can retain a
single surviving thread's process view after an already-observed leader exits.
Groups first met after leader exit remain unadmitted.
User-facing limits live in
[docs/known-limitations.md](docs/known-limitations.md).

The older startup/refusal numbers retained in this entry are historical
measurements from before the host policy above, not current old-host support
or a product startup SLA.

### Scale and --system

- An inventory plan that exceeds the endpoint budget below 8,192 now names
  the fix: the refusal ends with `raise --max-endpoints (up to 8192)`.
  At the 8,192 maximum the hint is omitted.
- System scans treat kernel threads as verified absence: a thread with no
  memory mappings and the kernel-thread flag is recorded as having no
  providers instead of an error.

### Inventory output

- Text snapshots carry a `key operations:` summary line. This version
  never reports key operations, so it always reads `key operations:
  not reported by this version (planned for 0.6.0)`; per-category
  completed/failed/active counts are planned for 0.6.0. JSON reports
  `object_observations.status: "unavailable"` with reason
  `journal_unavailable` and empty object/key-operation rows.
- A combined key label is withheld when the class and key type are
  incompatible, instead of printing a misleading label.
- Edwards and Montgomery key types are recognized at their standard
  numbers in FULL object reads.

### Identity and containers

- Discovery can use a retained single live survivor after an already-observed
  leader exits, and confirms member-carrying reads through that member's
  executable. Groups first met after leader exit and groups with multiple live
  survivors remain unadmitted in live capture.
- The example Kubernetes DaemonSet raises the observer memory limit to
  768Mi.
- Knative qualification requires exact warm counts (1,200/1,200 observed).
  The first cold request observed 84/1,200 before probes attached, with no
  kernel event loss; this remains a disclosed coverage limitation.

### Privacy and capture

- The FULL object-attribute read set is approved in
  [allowlist-v3](docs/privacy/allowlist-v3.md): class, key type, token
  flag, value length, RSA modulus bits and finite EC parameters, with
  the result rules, retention table and publication section. Nothing
  else in v3 grants capture.
- `--counter-mode counts|timestamps|latency` selects kernel-aggregated
  capture for `profile`/`run` with `--mode metrics` on eligible LP64 hosts,
  subject to independent verifier, feature and memory limits. A refused
  start exits nonzero without a report or starting the requested workload.
- Startup readiness bounds are disclosed harness parameters, never a
  product cold-start SLA; see [known limitations](docs/known-limitations.md).

### Packaging

- Official release builds are FULL by default (object-attribute capture
  on); `--capture-mode p0` selects the P0 variant for the
  verifier-budget lane.
- Release packages record the capture mode and feature set in
  `RELEASE.json`.
- Update current host builds to Rust 1.99.1. Preserve the pinned BPF nightly,
  linker and historical 1.98.1 baseline; CI selects the host transition
  explicitly and gives each source/configuration its own build target.
- Bind compiler notices to the selected release and refresh verified Rust,
  LLVM runtime and helper-image inputs. Image/package metadata checks do not
  replace the separate installed and packaging qualification.

### Fixed

- Return-probe attachment requires the functional kernel safety assessment
  even when the process leader has no seccomp filter. Shared Detailed capture
  paths enforce the same check, covering filtered siblings and filters
  installed after attachment.
- An ordinary native-retirement refusal during a `--manifest` capture writes
  the incomplete report and returns nonzero on the first stop. Original
  ownership remains quarantined and replacement admission remains blocked.
- Provider discovery retains usable function entries independently of version
  labels, including 68-entry legacy tables labelled 3.2, sparse tables and
  acquired all-NULL tables. Unavailable words and unusable targets remain
  explicit; they no longer erase other usable entries. Partial manifests
  preserve their observed ordinals and useful targets without claiming a
  complete table or stronger semantic authority.
- `inspect` and discovery refuse corrupt ELF segments and validate mmap
  segment ranges instead of misreading them.

### Known limitations

The v0.5.0 limits live in
[docs/known-limitations.md](docs/known-limitations.md#known-limitations-v050).
Known issues in this release:

- Strict scale and speed limits apply to captures actually using Multi.
  Safe scoped Singles on an eligible host stays correct, finite and disclosed.
- Historical startup measurements remain historical; declared readiness
  bounds are harness parameters, not a product cold-start SLA.
- Counter modes need an eligible LP64 host and independent load/feature/memory
  checks. Stock pre-Multi hosts refuse early with `uprobe-multi-required`;
  no user workload starts.
- Per-call profile/trace capture stays fixed at 512 attach slots
  (2,112 only in the WIDE source build); counter banks share one
  65,536-entry return-value pool.
- A capture follows at most 256 provider loads and tracks at most
  16,384 program images; past either limit the report carries a named
  gap. Stopping a very large capture can refuse its fixed graph pool
  and end as a finite incomplete stop.
- Processes already running when the capture attached lose their
  first burst of calls; tools that exit before their first binding
  cannot join.
- A same-address unload and reload between two scans shows one
  instance, as does a finalize/initialize cycle inside one load.
- In containers, a process that loaded a provider before a copy-up is
  attributed to the copied-up file and its later calls are missed;
  restart such processes.
- A provider first loaded mid-capture can lose the calls made before
  its watch begins; the JSON states the unwatched window.
- A `profile` or `trace` output has no per-run marker for calls made
  before a provider's probes landed; inside a nested PID namespace
  attach can take up to about 7 s.
- A timed run shorter than the first full pass reports 0 callers with a
  `no complete collection pass` gap.
- Short-lived processes missed at system scale are counted only as
  gaps; their calls through attached providers still count.
- This version reports no key operations (planned for 0.6.0);
  mechanisms and API results are reported as before.
- A process whose main thread had already exited when first met is not
  admitted, and its calls are not counted.
- Loader inspection still pending when process custody ends can remain
  unavailable and produce a `discovery_truncated` gap; call counts are independent.
- A post-exec instance whose semantics cannot be proven appears as a
  named gap, not a joined instance.
- Historical 5.15 per-copy attribution and non-leader exec results remain
  unqualified; stock 5.15 is outside current live support and refuses with
  `uprobe-multi-required`.
- A load, one call, unload burst inside about 1 ms reads the same as
  no calls unless the child is held with `run --pause auto` or kept
  alive past attach.
- System identity checks through the userspace backend have a measured btrfs
  regression. The comparison on Fedora Linux 7.2.9 used GNU builds at
  `b58ef1b5`, compiled with Rust 1.99.1, and 400 processes × 8 mock providers
  over 10 matched rounds with
  equal coverage. Confirm-stage p95 rose from 66.600 to 84.055 ms (+26.21%);
  whole-pass p95 rose from 255.444 to 288.012 ms (+12.75%). These are scoped
  measurements, not bounds for every host. The default `auto` backend uses
  kernel identity where available; further speed work is planned for 0.5.x.
- In long system-wide runs, a live publication that stops making
  progress is abandoned after 6 seconds with a named gap; the capture
  keeps running and coverage reads partial.
- On some overlayfs setups before Linux 6.8, a provider whose /proc
  maps rendering cannot be proven carries an explicit unproven-maps
  note, and callers mapping it may stay unbound.
- The final 1,800-second SYSTEM+manifest soak passed on Fedora Linux 7.2.9
  with a 1,860-second observation window, exact physical call counts and a
  proven final drain. Semantic sheds and named-budget refusals remain disclosed
  in [known limitations](docs/known-limitations.md). The earlier failed run
  remains historical; 4 h and 24 h runs remain unqualified.

### Qualification of this release

The following scoped checks passed during release preparation:

| Environment | Checked behavior |
| --- | --- |
| Linux 6.6.157, 6.12.111 and 6.18.58 guests | 75 BPF roots per kernel: object loading and the declared verifier budgets. |
| Linux 7.0.0-38-generic | Four IA32 object canaries: FULL and P0 completion and blocked START, with exact counts, privacy checks and owned cleanup. |
| Fedora Linux 7.2.9 | Filtered-sibling and late-filter return-probe safety, short and 1,800-second SYSTEM+manifest soaks. |
| Ubuntu 26.04 GitHub-hosted runner | PID/system × metrics/profile capture: 20,000 exact calls per cell, zero event loss and proven final drain. |

Complete host CI, coverage, the full privacy matrix and extracted-package
recipient checks are separate release gates. The limitation disclosures above
also apply to successful captures.

## [0.4.0] - 2026-10-21

v0.4.0: `inventory --cgroup` scope, offline `inventory
diff` comparison, inventory diagnostics, executable naming for trace and
inspect output, opt-in caller cgroup metadata, explicit endpoint and
identity-proof controls, and hardened final-output semantics. The
object-attribute capture is not enabled in v0.4.0: the release bytes
build with the attribute gate shut (P0-only), so no BPF program reads
object attributes. Every profile, metrics and trace document discloses
this as structured evidence (`evidence.object_capture.available: false`,
`reason: "not_enabled"`), and `p11scope doctor` names it in its
`object-attribute capture` row. Counts, mechanisms and all other P0 facts
are exact; only attribute semantics are withheld. FULL capture stays the
default for diet/qualification work and returns when it fits the verifier
budget (policy: [docs/privacy/allowlist-v3.md](docs/privacy/allowlist-v3.md)).
Limits below live in [docs/known-limitations.md](docs/known-limitations.md).

### Added

- `p11scope inventory --cgroup <path>` observes a cgroup subtree, including
  descendants, across scan/auto/native and the existing output modes.
  Discovery retains the selected root, requires initial PID numbering with
  matching procfs, and reports bounded partial work as explicit gaps. Quiet
  cgroup usage stays `unknown`: endpoint membership samples do not prove
  continuous residency and cannot authorize `watched_no_use`. Scoped native
  owner admission stays deferred, and public live cgroup qualification
  remains a development gate. See
  [docs/schema/inventory-v1.md](docs/schema/inventory-v1.md#cgroup-scope).
- `p11scope inventory diff before.json after.json` compares two saved
  inventory v1 snapshots as an ordinary user: no live process lookup, no
  provider load, no capture privileges. Readable text groups observations
  by recorded application path and module content; `--json` emits one
  `p11scope/inventory-diff/v1` document and `-o` saves it atomically.
  Counts stay separate per-window lower bounds (no deltas are inferred),
  and absence never proves removal. See
  [docs/schema/inventory-diff-v1.md](docs/schema/inventory-diff-v1.md) and
  [docs/usage.md](docs/usage.md#offline-inventory-comparison).
- `inventory --diagnostics <f.jsonl>` with optional `--diagnostics-pid <n>`
  records a separate JSONL file explaining native count reads, ownership
  changes, allocations and withheld growth (`--capture native` or `auto`;
  explicit `scan` is refused). Two rolling buffers retain recent history
  under fixed budgets; the footer reports spans, eviction, filtering and
  settlement independently. Delivery is atomic and private (0600),
  independent of the other final sinks. See
  [docs/schema/inventory-diagnostics-v1.md](docs/schema/inventory-diagnostics-v1.md).
- Trace rows carry an executable label when p11scope can establish which
  process image made the call, else `Unknown executable` with the retained
  PID/TID; previously printed rows are never renamed later. Cgroup traces
  need calls on both sides of a validated sample, and installed cgroup
  naming checks are still in progress. See the [trace privacy
  contract](docs/privacy/allowlist-v3.md#trace-executable-labels-p5u-2026-10-09).
- `inspect --pid --json` gains additive `application`/`application_status`
  fields naming the observed executable (path, device, inode, mtime, start
  time) or a finite reason when naming is withheld; text output shows the
  same detail. Consumers that ignore unknown fields stay compatible. See
  [docs/schema/inspect-v1.md](docs/schema/inspect-v1.md).
- `inventory --caller-metadata=cgroup` opts in to finite sampled caller
  context from the original retained process's cgroup membership
  (canonical container IDs and pod UIDs as lexical hints, never proof of
  orchestrator ownership). The default `none` opens no metadata files, and
  a genuine native caller-use binding is required. Installed
  multi-container/pod qualification remains open. See the [DR04
  contract](docs/privacy/allowlist-v3.md#dr04-caller-metadata-2026-10-18).
- `inventory --max-endpoints <n>` (1..=8192; 4096 when absent) selects the
  capture-lifetime physical endpoint budget, reported in
  `budgets.inventory_endpoints`; IDs are append-only and unloading a
  provider never refunds capacity. The 8192 upper bound is a candidate
  policy limit, not a measured release envelope.
- `inventory --system --identity-backend auto|userspace|kernel` selects the
  system-sweep identity proof backend, disclosed in
  `observation.identity`. Explicit `kernel` validates numbering, BTF,
  strict load and a functional probe before capture starts, or refuses
  with a named reason before any capture output is created. An explicit
  value under `--pid` is a usage error; the same holds under `--cgroup`.
- Repeatable `inventory --manifest <m.json>` retains explicit operator
  inputs to prepare a separate attested Detailed subset under `--capture
  auto` or `native` (`scan` plus a manifest is an argument error before
  output files open). The inventory document and event stream carry the
  additive instance projection (`instances[]`, `semantic_edges[]`,
  `observation.semantic_capture`, `instance_observed` and
  `semantic_edge_observed`); preparation alone does not activate positive
  instance delivery.
- The metrics lane now carries `attach_backend` like the profile lane
  (selection disclosure only; metrics gains no selection verdict
  authority), and static probe detach/reattach history is published
  through `skipped` records with two fixed reasons. `edge_observed`
  gains additive `identity_context`.
- The dashboard scrolls with `j`/`k` and cycles summary/evidence/gaps
  with `tab`. At small sizes a compact summary keeps one
  executable/module pair visible; below the useful compact size the view
  asks for a larger terminal.

### Changed

- Inventory text snapshots lead with an application/module overview:
  detailed retained paths, identities, states and coverage follow. The
  application label is the observed executable's basename (an interpreter
  stays `python3`, `java`, ...); missing names read `Unknown executable`
  or `Unknown module`; retired images say `Application executed a new
  image` and exited callers say `Process exited`.
- Final outputs are attempted independently. After `started`, a returned
  event-log error retires that writer while observation continues to its
  ordinary stop; the atomic `-o` commit and stdout are still attempted,
  any returned sink error gives exit 1 with sink-specific diagnostics,
  and `ended` is never fabricated or retried. On pipes, FIFOs and
  terminals, five seconds without a positive write fails stdout with
  exit 1; a later delivered stop signal cancels final output while the
  signal already used to stop capture permits healthy output. The native
  stop line now reads `p11scope: output attempts finished; ...`.
- Stderr diagnostics run through a bounded sink: a stopped or closed
  stderr sheds them instead of stalling capture, and delivery never
  determines the exit status.
- `p11scope-discover` prints expanded usage guidance and a `Manifest
  written ...` stderr line naming the explicit `--manifest` attestation
  the result still needs.

### Fixed

- A returned event-log error no longer loses the `-o` report (C5.4 I-4):
  the writer retires, the independent report and stdout are attempted,
  and each failed sink is identified. A readable `ended` alone still does
  not confirm successful sync.
- A run stopped with zero completed passes records a `no complete
  collection pass` scope gap plus one informational stderr line instead
  of exiting 0 with 0 passes, 0 callers and 0 gaps; exit 0, output
  schemas and gap accounting are preserved.

### Security

- `inventory --cgroup` refuses with `pid-namespace-mismatch` when the
  observer's PID namespace or `/proc` does not match, extending the
  fail-closed PID-namespace handling to the new scope; the refusal
  precedes report, event and diagnostic output creation.

## [0.3.0] - 2026-10-08

Per-edge entry counts end to end (DR-02 closed): the native inventory lane
publishes saturating lower-bound entry counts with first/last-seen
timestamps across the JSON document, the event stream, and the dashboard;
load-instance continuity with sharded discovery; a 2 MiB lifecycle ring
with fill telemetry; and the stale-quiet label fix.

### Added

- E16 execution-surface qualification checks that discovery finds, or
  explicitly refuses, PKCS#11 code in six shapes. A control provider and a
  synthetic client-side HSM proxy (socketpair only, no remote HSM) are
  admitted with exact endpoint counts. A table linked statically into an
  executable, and one reached only through `Vendor_GetFunctionList`, are
  admitted under `--module` as 104 identity-pinned count-only endpoints.
  Exports without a table get an explicit no-table record. Anonymous JIT
  code is never admitted. Unhinted `--system` skips the static,
  vendor-only and direct-export shapes without a record. E16 measures this
  as a coverage gap rather than claiming coverage. The new parts:
  - fixtures under `tests/fixtures/e16/` that share one hold protocol;
  - `tests/e16_execution_surfaces.rs`;
  - `scripts/qualify-e16-surfaces.py`, a provenance-bound privileged
    runner built on the receipt seams, whose `--self-test` runs in CI;
  - `tests/python/test_e16_oracle.py`, with a regression for each of the
    eight archived-runner defects.

  On the host, the hinted campaign passes all six surfaces. The
  system-mixed campaign stops at UNKNOWN because the 512-slot attach
  ceiling refused one surface. No product code changed. See
  [docs/qualification/e16-execution-surfaces.md](docs/qualification/e16-execution-surfaces.md).

- The native inventory lane publishes per-edge entry counts: an edge whose
  CALLER_USE row binds to an admitted caller incarnation reads `counted`
  with a saturating lower-bound `count` of entries since the pair's first
  record (including calls that returned errors), `since_ns` at that first
  record, and `last_seen_ns` at pass resolution — in the JSON document, the
  `edge_observed` event stream, and the dashboard/pager alike. A pair
  insert failure (the CALLER_USE map was full) reads `unknown` with the new
  reason `uncounted`, never 0, naming the `PairInsertFailure` evidence; no
  watch starts again in that capture. `edge_observed` also emits count
  changes at most once per edge per 10 s with the latest count; class
  changes still go out at once and the final sweep stays exact. See
  [docs/schema/inventory-v1.md](docs/schema/inventory-v1.md) and
  [docs/privacy/allowlist-v3.md](docs/privacy/allowlist-v3.md).

- The native inventory oracle checks per-edge counts against the workload
  ledger: P1/P2 edges read `counted` (even the unattested copy) with the
  exact attach-side count when the feed covers every in-window call, and
  must-fail fixtures cover above-ledger, published-0, absent-as-0 and
  pre-admission-counted outputs. DR-02 is closed by the M2 cost gate
  (counting overhead immaterial on every cell over 250 ABBA samples; 0
  count errors over 80 on-arm samples). See
  [docs/known-limitations.md](docs/known-limitations.md).

### Changed

- A process is a caller of a provider only through an executable mapping
  of it (owner ruling, C7 A6). Past the deep-scan cap, `inventory --system`
  now proves and counts only the executable (`x`) ranges of a provider in
  another process's `/proc/<pid>/maps`; ranges without `x` are neither
  proven nor counted. A process that maps a provider file only without `x`
  (a scanner `mmap`-ing it read-only) is no longer attributed as a caller,
  and is not an attribution loss or a coverage gap. A maps-key collision
  (btrfs subvolumes) on a data range no longer costs an edge whose
  executable range is proven to be the held file. Deep scans already
  required an executable mapping, so both paths now apply one rule. No edge
  is reported without a passed like-for-like proof, as before, and the
  schema is unchanged. Proof reads drop to about one per mapped library;
  the pass-time effect is not measured yet. See
  [docs/known-limitations.md](docs/known-limitations.md).
- The Inventory objects' lifecycle ring is 2 MiB (about 2,260 records),
  up from 64 KiB: at 1,000 exec/s with 448 processes the M4 cell reads
  zero ring loss, zero demoted edges and zero recovery rescans. The
  Detailed path keeps its 64 KiB compiled ring. Each Inventory drain
  records its producer-minus-consumer high-water fill, printed on the
  `P11SCOPE_STAGE_TIMINGS=1` pass lines and the stop line as bytes and
  ring share; the schema is unchanged (no new `observation.lifecycle`
  key). See [docs/known-limitations.md](docs/known-limitations.md).
- Past the deep-scan cap, `inventory --system` runs the phase-1 maps
  sweep and the confirmation reads on up to 4 threads (the observer's
  usable CPUs), each over a contiguous range of at least 256 processes. The
  reads of each thread are replayed in pid order against the capture
  budget, so attribution, losses, gaps and budget ceilings are exactly
  the serial ones; only wall time changes. The proof-stat pool now runs
  only on the serial path. Interleaved serial and sharded runs on one
  host at 4,096 processes cut the pass p95 from about 1.06–1.09 s to
  about 0.61 s on 4 CPUs and from about 1.06 s to about 0.75 s on 2 CPUs
  (one core with SMT), with identical output; these numbers are
  indicative.
  The phase-1 maps sweep of `--cgroup` and `--system` capture discovery
  past `--max-scan-pids` is sharded the same way.
  `P11SCOPE_SHARD_THREADS=1` (diagnostic) forces the serial path. See
  [docs/known-limitations.md](docs/known-limitations.md).

### Fixed

- Live inventory reads no longer show a stale `quiet` while a first use
  waits for its decision (DR-LIVE-LABEL-LAG). While the binder holds a
  read-but-undecided witness row of a watched caller's pid on the edge's
  module, the edge reads `unknown`/`pending_first_use`
  (`capture coverage lost | activity unknown | entries ?`) on the
  dashboard and in mid-run `edge_observed` records, and the watch's
  proven-clean instant is not extended over the row. Once the row binds
  the edge reads `witnessed` (or the unbound reason when it does not);
  the `-o` snapshot and the final sweep are unchanged and exact. The
  native oracle now compares every dashboard frame with the edge state
  at that frame's pass from the event stream. See
  [docs/known-limitations.md](docs/known-limitations.md).

## [0.2.0] - 2026-10-05

Module/caller inventory and usage observation, Kubernetes deployment, and
fail-closed PID-namespace and privilege handling. See
[docs/known-limitations.md](docs/known-limitations.md) for the v0.2.0 limits.

### Added

- `p11scope inventory [--pid <n> | --system]`: answers "which module is used
  by whom" over one snapshot pass or a `--duration` window. Reports callers
  (per process incarnation), modules (per physical object), and caller/module
  edges with usage coverage, lifecycle, and explicit gaps. `--json` prints
  the `p11scope/inventory/v1` document
  ([docs/schema/inventory-v1.md](docs/schema/inventory-v1.md)); `-o <out.json>`
  writes it atomically; `--dashboard` runs the live read-only dashboard
  (scrollable edge table, coverage header, bounded log tail; degrades honestly
  to snapshots on a pipe, never ANSI); `--event-log <f.jsonl>` appends the
  versioned JSONL observation-event stream
  ([docs/schema/inventory-events-v1.md](docs/schema/inventory-events-v1.md))
  with size rotation and retention accounting.
- `inventory --capture auto|scan|native` (default `auto`): the scan lane reads
  `/proc` only (every edge's usage coverage reads `unknown`, never a zero as
  fact); the native lane loads the Inventory BPF object, attaches every
  admitted provider entry, and binds each positive use to the exact caller
  image (`witnessed`) or reports module-level use by an unidentified caller.
  An edge whose entries were all attached under proven health reads
  `watched_no_use`. `native` that cannot start is an error naming why; `auto`
  falls back to scan with a named gap. Witness-only in this release: no
  per-call counts (see Known limitations).
- Native caller binding: each `CALLER_USE` witness binds through a task-cookie
  query on the incarnation's held pidfd, recorded after admission, with no
  exec or lifecycle loss since and no competing image. New JSON:
  `modules[].unbound_use`, `observation.native_witnesses` (rows/bound/unbound
  census with per-reason codes and per-row placement), exec retirement
  (`exec_retired`), exec-coverage gating, and the `ambiguous shared endpoint`
  rule. Zero false joins is the hard bar.
- The native lane attaches through uprobe-multi groups where a functional
  probe (never a version check) shows support: one immutable link per provider
  object per extend (8–96 entries per link, sized near 200 ms per attach), so
  hundreds of entries detach in well under a second on 6.12/7.x and
  `observation.retirement` reads `closed`. New
  `inventory --attach-backend auto|multi|singles`; `observation.attach`
  discloses selection, mechanism, fallback reason and PID-scope filter.
  `--pid` uses Multi only where the kernel pid filter is proven to cover every
  thread, else per-offset links bound to the target.
- The native lane drains the kernel lifecycle ring every 10 ms, including
  while a pass collects `/proc` on a worker thread; a found loss starts a
  bounded recovery rescan at once and stays reported.
  `observation.lifecycle` counts records, ring loss, malformed records, failed
  drains and recovery rescans.
- The event stream emits `edge_observed` in production (both lanes): a record
  when an edge is new or its class changes, at most 4,096 per pass with the
  rest counted and carried, plus one exact sweep before `ended`, so a replayed
  stream equals the snapshot. Each distinct gap is published once per run
  (`gaps[].repeats`, `gap_recorded`/`gap_repeated`, `ended.edges_unretained`).
- `inventory --system` and `inspect --system` attribute callers past
  `--max-scan-pids`: the cap bounds deep scans only; every other process
  whose maps show a pinned provider object is attributed after a like-for-like
  `map_files` proof (pidfd and start-time pin, maps re-read, exe identity
  unchanged). New `maps_matched` / `not_selected` states, `mapping.evidence`
  (`deep_scan`/`maps_match`), the reshaped `scan` block, and per-category
  `maps attribution` losses. The proof needs `CAP_SYS_ADMIN` or
  `CAP_CHECKPOINT_RESTORE` to follow `map_files`; without it nothing is
  attributed by maps and the `maps attribution` losses say so.
- Per-edge semantic summaries (S1): `edges[].semantics` labels plus per-edge
  `mechanisms` and `operations` aggregates where an authorized feed observed
  them; scan-only edges stay `unknown (semantic capture withheld)`.
  Same-file double-load detection latches affected edges to unknown with a
  named gap.
- `inventory --max-gaps <n>` (1–65,536; default 1,024): retained gap history
  bound; gaps past it count in `gaps_suppressed`, never silently.
- `P11SCOPE_STAGE_TIMINGS=1` prints per-pass inventory stage timings to
  stderr. `profile`/`trace` discovery gains per-stage timing, queue-age and
  resource evidence (`evidence.scheduling`).
- Kubernetes: `deploy/k8s` is a least-privilege node DaemonSet (drop ALL plus
  `SYS_ADMIN`, `SYS_PTRACE`, `DAC_READ_SEARCH`, hostPID, read-only cgroupfs,
  capped `/tmp`, read-only root, seccomp `RuntimeDefault`, no token, no RBAC)
  with numbered manifests and a privilege rationale; `k8s-profile-entry`
  targets a pod by `--pod-uid` (or `--cid`) and refuses ambiguous matches;
  `scripts/kind-e2e.sh` is the committed kind end-to-end test with ledgered
  workloads and concurrent per-pod captures.
- `p11scope inventory` publishes caller `pid`, `start_time` and `image.exe`
  (owner ruling FB-PRIV): `/proc`-derived caller identity, documented in the
  inventory schema and in the allowlist-v3 "Inventory caller identity"
  section, which is implemented in this release (the rest of v3 stays
  proposed; allowlist v1/v2 remain the implemented capture contracts). Nothing
  new is captured: every field comes from `/proc` reads the scan lane
  already makes.

### Changed

- `--system` identity proofs: the proof-stat pool (the bounded `map_files`
  proof workers) engages only for a batch of 128 or more ranges. Typical
  per-process batches are 30–45 ranges, so by default a pass runs the
  serial path, which measured faster: a quiet-window A/B at 4,096
  processes against the qualified cut (pool from 8 ranges) saved about
  230 ms per pass at 2 CPUs (1,797 ms vs 1,568 ms pass p95) and about
  625 ms at 4 CPUs (2,220 ms vs 1,595 ms), nearly all in the confirm
  stage. Results are identical by construction; only wall time changes.
  Indicative single-host numbers (2 physical cores with SMT, Linux 7.0,
  btrfs).
- Classic `profile`/`trace` `--attach-backend auto` is decided by functional
  probes, not the 6.9 version floor: multi only where the probe links one
  (and, under `--pid`, only where it also proves the kernel pid filter).
  New `evidence.attach_backend` in profile reports and the trace terminal
  record discloses the selection, any fallback reason and the `--pid` scope
  filter; a fallback is also printed on stderr before the readiness line.
- A written capture can now be `COMPLETE`. The Detailed stop gate refuses new
  BPF callbacks and waits for admitted ones to finish; when quiescence is
  proven, both terminal drains reach their quiescence positions with no record
  past them, and the build is x86_64, `evidence.drain_proven` is true and a
  clean run reports `COMPLETE` (`verdict_detail: "clean_proven"`). New
  `evidence.stop_quiescence`; the trace terminal `EVIDENCE` carries the sealed
  verdict with `final_drain` equal to `drain_proven`. Every other terminal
  document stays `PARTIAL` (owner ruling B).
- A trace stopped by its event cap (`--max-events` or the 10,000,000 default)
  stays `PARTIAL` with cause `trace_truncated`, even behind a proven drain.
- The classic `inventory` loop ends cleanly on SIGINT/SIGTERM/SIGHUP: the
  stream's `ended`, the `-o` document and stdout are still written. The native
  stop writes the report first (at most 10 s of retirement wait), then finishes
  the detach after the report; a second signal once the report is written exits
  at once and the kernel releases the remaining links.
- The dashboard services the native lane through the same loop as the classic
  path and draws only inside service ticks with a non-blocking frame writer: a
  stalled terminal never delays capture. Shed frames are counted and reported;
  stderr diagnostics go to the log tail while the dashboard owns the screen.
- Every profile `mechanisms[]` row whose `params` is `null` now says why in
  `params_omitted` (`policy`, `no_shape`, `decode_failed`).
- The flat scan-cap gap is replaced by `discovery capped` (only when something
  stayed unexamined) or an `attribution complete` note; `scan.status` reads
  `complete` past the cap when nothing was left unexamined and nothing was lost.
- `docs/usage.md` documents the symlink policy (inputs follow and pin;
  outputs never follow), the cleanup progress lines, `cleanup incomplete` and
  exit 130, and the PID-namespace and paranoid ≥ 3 behavior.

### Fixed

- `inventory -o <out.json>` buffers the JSON write: a 4,096-process run
  issued about 557,000 `write` calls for the output file and now about
  2,100, and the pause before exit dropped from about 3.5 s to about
  0.1 s on that host. The document is unchanged.
- `p11scope-discover` re-reads its own `/proc/self/maps` (up to 4 times)
  when another thread's `mmap` tore the snapshot, instead of refusing
  with "unsorted or overlapping"; a provider that starts mapping threads
  during discovery no longer fails it. A parse error is never retried.
- PID namespaces: an observer outside the initial PID namespace no longer
  publishes a silent zero claiming exact observation. p11scope reads its PID
  namespace and checks the mounted `/proc` is that namespace's own; on either
  mismatch it refuses `--pid`/`run`/`inventory --pid` with
  `pid-namespace-mismatch`, marks `--cgroup`/`--system` `PARTIAL` with cause
  `pid_namespace`/`proc_namespace_mismatch`, and carries `pid_namespace`
  (`observer`, `kernel_pids`, `proc_pids`) in every document plus a `doctor`
  row. A `/proc` with no entry for the observer refuses every capture
  except `inventory --system`, which warns and carries the `pid namespace`
  gap.
- `perf_event_paranoid >= 3`: `doctor` and the refusal now name the sysctl and
  `CAP_SYS_ADMIN` (the uretprobe self-probe and live-discovery probes attach
  through `perf_event_open`, which paranoid ≥ 3 refuses without it) instead of
  a lockdown/LSM/seccomp hint. Capabilities are judged where the kernel checks
  them (child user namespaces told plainly; unreadable `CapEff` no longer
  reported as dropped `CAP_SYS_ADMIN`).
- A second Ctrl-C while probe links close returns through the stop path:
  exit 130, the published report intact, post-cleanup reporting and
  destructors run. A failed capture still prints its live discovery-noise
  summary.
- A trace `-o` file that does not exist yet is created unnamed (`O_TMPFILE`)
  and linked at its name only once attached; filesystems without `O_TMPFILE`
  keep create-then-remove. An existing trace file is truncated only after
  attach; a failed start leaves a previous file as it was.
- Frozen watches render as `watch ended` / `capture ended`, never `Armed`;
  retiring/retired reads re-poll custody; pre-stop custody loss freezes
  watches at the last clean read; system-scope lifecycle loss demotes watches
  stickily; watches are withheld once the caller-use pair set saturates.
- The k8s pod-cgroup resolution is anchored at the kubelet hierarchy root and
  rejects decoy paths; the DaemonSet docs require `CAP_CHECKPOINT_RESTORE`
  when dropping `SYS_ADMIN` (past-cap `map_files` proofs need one of the two).

### Security

- Under `--pid`, classic `profile`/`trace` no longer links pid 0: uprobe-multi
  links name the target where the kernel pid filter is proven, else per-offset
  links bound to the target. This closes the PID-reuse exposure and stops the
  ~3.6 µs/call cost in unrelated processes mapping the provider (two probes
  per call on a `-O0` fixture, measured on host 7.0).
- Fail-closed PID-namespace handling above (silent-zero → refusal/lossy
  `PARTIAL`); no new PIDs are trusted across namespace boundaries.
- `(dev, ino)` object keys are not trusted alone on filesystems where they
  are not unique: maps-match attribution proves every range through
  `/proc/<pid>/map_files` like-for-like against a self-mapping of the held
  object (btrfs subvolumes, overlay with xino=off), and deep scans refuse a
  path-swapped object under the same maps key. The range-proof skip applies
  only on ext2/3/4, XFS, squashfs and EROFS; tmpfs was removed from that
  allowlist (32-bit wrapping inodes).
- `p11scope-discover -o` publishes private (0600) and atomically, and refuses
  symlink/FIFO/socket/device/directory names and non-sticky world-writable
  directories. A `--manifest` that changes size while read is refused.
- Spawned children close inherited descriptors (`close_range`, with a fallback
  that enumerates only after refusal), so a sibling test's child can no longer
  hold another child's exec pipe open past its deadline.
- The k8s entry script requires pod-cgroup depth/shape to match a kubelet QoS
  layout and rejects candidate paths with control characters.
- The static observer now links musl 1.2.5 with Rust's CVE-2026-6042 and
  CVE-2026-40200 patches (was musl 1.2.3).

### Removed

- The Rust 1.88 MSRV: the release compiler (`.release-rust-version`,
  currently 1.98.1) is the only supported toolchain. The 1.88 CI job and
  floor assertions are gone; the digest-pinned helper build containers and
  the release licence notices move to `rust:1.98.1`.
  `rust-version` fields name the release major.minor (`crates/ebpf-common`
  stays at 1.97 with the pinned BPF nightly until the C7 bump).
- `k8s-profile-entry` API mode (`--pod NAME`, `--namespace`, `--container`)
  and its curl/jq dependency, `deploy/k8s/rbac.yaml` (observer Role) and
  `deploy/k8s/holder.yaml`. Pod targeting is by `--pod-uid`/`--cid` from the
  node's cgroup tree; the observer has no API token and no RBAC.
- `scripts/verify-k8s-attach.sh`, replaced by `scripts/kind-e2e.sh`.

### Known limitations

See [docs/known-limitations.md](docs/known-limitations.md) for the v0.2.0
user-facing limits (kernel tiers, scale, loss and coverage, scopes, counting,
platform, packaging). The v0.1.0 limits below stay for that release.

### Qualification of this release

Kernels: 5.15.221, Ubuntu 6.8.0-142, 6.12.111, 7.2.6, via
`scripts/qualify-release-matrix.sh` (vng guests, release binaries, Rust
1.98.1). The qualified binaries were built from `f824046`; the release
candidate differs from that tree only in the classic `--pid` attach path,
`--event-log` hardening, the `--duration` bound, a doctor refusal-string
wording correction, the 128-range proof-stat pool threshold, the
buffered `-o` write, the retried `p11scope-discover` self-maps read,
CI and test-fixture fixes, and the 0.2.0 version. The classic `--pid`
path was separately vng-qualified 9/9 on all 4 kernels.

Checks, per kernel: `--version`, `doctor` capability tier T1
(`capture available`), the public CLI matrix 13/0, the inventory scan
lane, native backend selection (per-offset with the disclosed probe
reason on 5.15, uprobe-multi on 6.8+), and the pid filter. The
privileged library runner passes 61/61 cells on 6.8+ and 57/61 on 5.15
(see [docs/known-limitations.md](docs/known-limitations.md): physical-identity
controls and non-leader exec handling are unqualified on 5.15). The
native C8 oracle, after the oracle fix on this branch (exec-chain rows
counted, dashboard frames compared at their own pass), leaves only the 3
C6 attested-delivery cells unmet on each kernel — `inventory` has no
`--manifest` flag, so attested delivery cannot be exercised.

Re-run from the repo root (release binaries for `<RC>` staged as
`p11scope`, `p11scope-lib`, `p11scope-bpfmulti` in the bin dir):

```sh
export CARGO_BUILD_JOBS=4 TMPDIR=/var/tmp/p11scope-ws-tmp
scripts/qualify-release-matrix.sh --rev <RC> --bin-dir ~/.cache/p11scope-vng/rc-qualify-bins-<RC>
```

The short measurement tier: M0 PASS (29 of 29 units valid, and 43 of 43
in the re-measure); M1 pass p95 on this release's code ~0.30 s at 448
processes and ~1.61 s (native) / ~1.70 s (scan) at 4,096, over the 1 s
target at 4,096; M4 lossless at 100 exec/s and ~100 ring records/min
lost at 1,000 exec/s (448 processes, native lane); proof-stat pool A/B
as under Changed. See
[docs/known-limitations.md](docs/known-limitations.md) for the numbers
and method. Explicitly out of scope for v0.2.0: a long soak and a v0.1.0
comparison (see [docs/known-limitations.md](docs/known-limitations.md)).

## [0.1.0]

First release. p11scope is a passive, non-interposing PKCS#11 observer for
Linux: it attaches eBPF uprobes to a running application's PKCS#11 provider at
offsets discovered from the provider's own function table, and reports which
functions, return values and latencies it observed — without replacing the
module, changing the application's configuration, or calling into the
provider during capture.

### Commands

- `p11scope doctor` — read-only preflight. Loads the real embedded BPF object,
  performs a self-uprobe, and reports one finite availability tier (T0–T4)
  for the host and an optional `--pid`/`--cgroup` target.
- `p11scope inspect --pid PID` — read-only discovery report: mapped providers,
  function-table surfaces, interface discovery and pinned file identities
  (`--json` for machine output). It loads no BPF and makes no PKCS#11 calls.
- `p11scope profile` — aggregate function, return-value and latency counts for
  a `--pid`, a `--cgroup` (and every descendant cgroup), or the whole machine
  (`--system`). `--mode metrics` reads the aggregate maps only and reads no
  call arguments in the kernel.
- `p11scope trace` — one line per completed call for a bounded window, ending
  in a machine-readable evidence record.
- `p11scope run [--pause never|auto|always] [--trace] -- CMD` — starts an owned
  command and starts capture before releasing it, so providers the command
  loads later are hooked through the loader/export path.
- `p11scope-discover --module /abs/path/provider.so [-o manifest.json]` — the
  optional offline helper. It executes provider code in its own unprivileged
  process and writes a `p11scope-manifest/5` manifest. The observer never runs
  it; passing its output with `--manifest` is an explicit operator attestation
  of function names and offsets.
- `--version` on both binaries prints the release version.

### Discovery

- Manifest-free memory-scan discovery of providers already mapped by the
  target, including stripped providers with no `C_*` symbols. Cumulative
  function-table support: PKCS#11 2.00, 2.01–2.40, 3.0, 3.1 and all 104 slots
  of the final 3.2 interface. Alternate, null or unreadable interface names
  are walked only as independently corroborated known prefixes.
- A newer minor version of a known major (a 2.x table after 2.40, a 3.x
  table after 3.2) is walked as a known prefix. The memory scan, the export
  path and `p11scope-discover` all read the 68 or 104 slots of the newest
  known layout. The appended slots are not hooked: the report names them as
  a surface gap and stays `PARTIAL`. A table with a new major version is not
  walked.
- Discovery continues while a capture runs: loader hooks on the five built-in
  entry points (`C_GetFunctionList`, `C_GetInterfaceList`, `C_GetInterface`,
  `NSC_GetFunctionList`, `FC_GetFunctionList`, plus `--hook-symbol`) pick up
  providers loaded after attach.
- System and cgroup inventory refreshes rotate bounded admission attempts
  past unreadable processes, allowing later callers to be considered without
  increasing the per-tick count or time limits.
- Every accepted provider file is opened once, pinned by descriptor and
  SHA-256, and re-checked with `fstat` before, during and after capture; a
  change sets `evidence.provider_changed` and forces `PARTIAL`.
- Static probes default to one multi-uprobe link per attach group on kernels
  6.9+ when the kernel accepts multi, falling back to per-offset links if it
  does not; below 6.9 the default uses per-offset links
  (`--attach-backend auto|multi|singles`).

### Reports and evidence

- `profile` writes `p11scope/observed-profile/v3` and `profile --mode metrics`
  writes `p11scope/observed-profile/v3-metrics`
  ([docs/schema/observed-profile-v3.md](docs/schema/observed-profile-v3.md),
  with a JSON Schema beside it). Optional discovery input is
  `p11scope-manifest/5`.
- Function-level call, error, return-value and latency counts come from the
  kernel aggregate maps (`STATS`, `RV_COUNTS`), which are the count authority:
  per-call event loss is counted and disclosed but never changes them.
- Every report carries finite gap counters and a verdict. A written report's
  terminal verdict is always `PARTIAL`: detaching a perf link does not wait
  for BPF callbacks already running on another CPU, so no terminal snapshot
  can prove a final drain. `evidence.verdict_detail` says what is behind it —
  `clean_but_unproven` (no gap), `attribution_only` (counts exact; a name,
  owner, mechanism or semantic interpretation withheld) or `concrete_gap`
  (an observation loss or degraded semantics) — and `evidence.gap_classes`
  lists the causing fields per class (`observation`, `attribution`,
  `semantics`). The live evidence line names the same reason.
- Manifest-free (scan-only) function slots are semantics-unverified and
  count-only; mechanism, session and lifecycle semantics need an accepted
  `--manifest`. They still carry standard function names when the provider's
  own `.dynsym` exports every standard name exactly where its table points
  (`discovery[].tables[].linkage: "exports"`); otherwise a row reads
  `unknown#<ordinal>`. Every row carries its exact target
  (`functions[].target`: pinned object identity and file offset) and the
  table positions that reach it (`functions[].ordinals`).
- `evidence.kernel_control` discloses the in-kernel accounting state: a
  `capture_halted` flag with finite reason names, and counts of owner
  admission and identity refusals. Any of them forces a concrete-gap
  `PARTIAL`, and p11scope prints one stderr line when capture halts.

### Privacy boundary

- The default capture policy is `allowlisted`: pointer-derived bytes reach
  output only by exact membership in a finite published set (a registered
  mechanism id or one of the 104 published function names). There is no
  decoder for PINs, key material, `CKA_VALUE`, labels, `CKA_ID`, plaintext,
  ciphertext, signatures, wrapped blobs, random output, raw mechanism bytes,
  raw session handles or ordinary buffers. Under this policy every mechanism
  has `params: null` and `templates.operations` is empty.
- The older unvalidated decoders exist only in a build with the
  off-by-default `unsafe-unvalidated-metadata` Cargo feature *and* an explicit
  `--unsafe-unvalidated-metadata` flag. The release artifact is built with
  `--no-default-features` and cannot enable them. That feature build loads on
  every qualified kernel including 5.15.
- The field-by-field inventory is
  [docs/privacy/allowlist-v1.md](docs/privacy/allowlist-v1.md) plus the
  [allowlist-v2.md](docs/privacy/allowlist-v2.md) extension. The secret-canary
  suite (`scripts/verify-canaries.sh`) plants sentinel PINs, keys, labels and
  buffers and scans every output and observer-owned BPF map for them.

### Safety

- On kernels where a uretprobe makes the target issue `__NR_uretprobe`, a
  seccomp-confined target could be killed by being observed. p11scope probes
  the kernel with its own child and refuses to attach to a confined target on
  an affected kernel unless `--allow-uretprobe-on-confined-target` is given;
  `doctor` reports the row.
- `run` never releases a root child: under `sudo` it drops the child to the
  invoking `SUDO_UID`/`SUDO_GID` account with no capabilities, `no_new_privs`,
  a small environment allowlist and no unrelated inherited descriptors.

### Fixed limits of the release build

- 512 physical probe-target (attach) slots per capture. Slots are lifetime
  allocations: a slot retired by an exiting provider is not reused
  (`slots` vs `active_slots`).
- 256 loader contexts per capture for late-load (`dlopen`) tracking.
- One capture-wide 512 MiB attempted-I/O budget for memory scans and
  scan-sourced file hashes, at most 256 MiB per scan/hash operation; 512
  accepted table candidates, 53,248 decoded table entries and 512 interface
  records. `--cgroup` and `--system` deep-scan at most 256 processes per pass
  by default (`--max-scan-pids`). Manifest inputs are capped at 16 MiB per
  manifest, 256 MiB per object and 512 MiB per manifest.
- Kernel-side capture state: a lifetime budget of 16,384 process identities
  per `profile`/`trace` capture (never reused; under `--cgroup` and
  `--system` every process created in scope spends them, whether or not it
  calls PKCS#11) and at most 16,448 threads with an in-flight call at once.
  Exhaustion is counted in `evidence.kernel_control`
  (`identity_budget_exhausted`, `owner_admission_failures`).
- The per-call event ring defaults to 4 MiB (`--ring-bytes`, 4K–64M); the
  live-discovery ring is 64 KiB for a named process and 2 MiB for
  `--cgroup`/`--system` captures. `trace` stops at 10,000,000 events
  unless `--max-events` sets another cap.
- Any bounded omission is reported and forces `PARTIAL`. The
  `wide-detailed-2112` Cargo feature builds a 2,112-slot profile from source;
  it is not the release artifact's profile.

### Platform and privileges

- x86-64 Linux, kernel 5.15 or newer. p11scope does not check the kernel
  version itself; an unsupported kernel fails with a named cause and a hint.
  Qualified kernels: Ubuntu 5.15.0-187, 6.1.188, 6.6.157, Ubuntu 6.8.0-142,
  6.12.111 and 7.2.6 (per-probe links below 6.9, uprobe-multi from 6.9),
  plus Ubuntu 7.0.0-31 on the host; see
  [Qualification of this release](#qualification-of-this-release).
- Capture needs root (`sudo`) or file capabilities on the observer binary.
  The attach floor is backend-dependent: the default tries uprobe-multi on
  kernels ≥ 6.9 and falls back to per-probe links if multi is unsupported.
  With multi active, `CAP_BPF` + `CAP_PERFMON` suffice to attach at
  `perf_event_paranoid=4` (measured 136/136); on the per-probe `perf_event`
  path a restrictive `perf_event_paranoid` needs
  `CAP_SYS_ADMIN`. Scanning a same-UID non-descendant also needs
  `CAP_SYS_PTRACE` under Yama `ptrace_scope=1`. See
  [docs/usage.md](docs/usage.md#privileges-per-environment).

### Release artifacts

- `p11scope-0.1.0-x86_64-linux-musl.tar.gz` — the statically linked observer
  with the BPF object embedded; the executable has no shared-library runtime
  dependencies.
- `p11scope-discover-0.1.0-x86_64-linux-gnu.tar.gz` and
  `p11scope-discover-0.1.0-x86_64-linux-musl.tar.gz` — optional, dynamically
  linked discovery helpers. Use the one matching the provider's ABI and C
  library; a static helper cannot `dlopen` a provider.
- `p11scope-0.1.0-source.tar.gz` — committed source plus the two pinned Aya
  archives. The remaining locked Cargo dependencies require network access or
  a pre-populated cache; toolchains and operating-system build tools are
  separate prerequisites.
- `RELEASE.json` and `SHA256SUMS` — release provenance and checksums for the
  public assets. The three binary bundles include project licenses, applicable
  third-party notices and build provenance. `scripts/build-release.sh` builds
  and verifies the binaries, remapping build-host paths so they do not embed
  the builder's home or checkout directory.
- Licensing: the observer is GPL-3.0-or-later and the BPF programs are
  GPL-2.0-only. `crates/ebpf-common`, which is compiled into both, is
  GPL-2.0-or-later.

### Known limitations

1. **Capacity.** The 512 slots are shared by every provider in the capture.
   `--pid`, `run` and captures aimed with `--module` admit providers in
   discovery order. `--cgroup`/`--system` captures without `--module` admit
   each provider whole or not at all, by value (`--manifest` providers, then
   corroborated tables, then heuristic finds, proxy closure arrays last), and
   heuristic finds may not use the last 128 slots (25%), kept for
   corroborated providers found later. A refused provider, or a refused growth
   of an admitted one, is reported with what holds the slots and forces
   `PARTIAL`.
2. **`--system` is a preview.** Whole-machine capture shares the 512 slots
   with every ambient provider on the host (NSS, `p11-kit-trust`, p11-kit
   proxies, …), takes seconds to start, and on busy hosts loses live-discovery
   records (reported as loss). Long
   `--cgroup`/`--system` captures of busy hosts can spend the 16,384-identity
   budget (about an hour at 5 new processes per second); later processes are
   then counted only as identity refusals. Measured on a desktop host
   (Ubuntu, kernel 7.0): the scan took 2.7 s and admitted four providers
   (272 slots, 544 probes) with exact SoftHSM2 counts, and refused the
   `libp11-kit` proxies whole, each needing about 6,000 more slots than the
   512 available.
3. **Coverage window.** Calls made before attach are not observed. Under
   `profile`/`trace --pid` and `run --pause never`, the first calls after a
   late `dlopen` can be missed before that provider's probes land.
   `run --pause auto` holds the child at each loader hit until the new
   provider's probes are attached: in qualification it captured every call
   of a child that `dlopen`s SoftHSM2 (2,000 iterations of six functions,
   plus setup), on the host and on all six vng kernels. A workload that exits
   within milliseconds can still end before attach completes. Manifest-free
   captures are count-only by design.
4. **Exec.** A `--pid` target that calls `exec` is not re-bound to the new
   image.
5. **Not observed.** Statically linked providers, JIT-generated or anonymous
   function tables, vendor-only interfaces (count-only or unknown), and calls
   through unsupported surfaces.
6. **Trace output** has no provider column; PIDs are host-namespace PIDs.
7. **Containers and Kubernetes.** `deploy/k8s` is an example, not a
   published image. Docker, shared-layer, kind and Knative capture is
   supported and passed on the release candidate; see
   [Qualification of this release](#qualification-of-this-release).
8. **`run` under `sudo`** clears supplementary groups; workloads needing
   an HSM/device group stay observable under `profile`/`trace` or a
   capability-carrying observer.
9. **Overhead** against SoftHSM2 `C_GenerateRandom` called back to back
   (about 0.8 µs per unobserved call) is about 4.1 µs added per call in
   `metrics` mode (6.3x wall clock), 6.8 µs in `profile` mode (9.7x) and
   5.5 µs under `trace` (8.0x). This is a worst case, not an envelope. With
   the default 4 MiB ring no per-call event was lost at that rate; aggregate
   counts stay exact even when events are lost. See
   [docs/usage.md](docs/usage.md#overhead-measured).
10. **Not claimed.** Continuous system inventory, caller attribution,
    capacity growth, cumulative counters across all providers by default,
    operation-level semantics beyond attested manifests, a first-use
    guarantee, supported event rates, long-duration/soak behaviour, and
    AArch64.

### Fixed during release-readiness work (2026-09-26)

Fixes to defects found while qualifying this release, before it was tagged:

- `run --pause auto` of a command that exits before its deferred loader scan
  keeps the capture and writes the report instead of failing with none.
- A `--pid` capture and a `run` capture whose target exits while live discovery is
  arming or preflighting end normally with their reports instead of failing.
- Already-loaded providers are named: tables whose ordinals agree with the
  provider's own exports get standard function names instead of `unknown`
  rows, and every row carries its exact target and ordinals.
- The verdict is split: a clean scan-only capture reads `attribution_only`
  rather than `concrete_gap`; the terminal verdict is judged on the final
  output accounting; the live line names why it is `PARTIAL`.
- `--cgroup`/`--system` admission is by value and whole-module with a
  capacity reserve, so ambient proxies (p11-kit) can no longer take every
  slot and starve the provider of interest; refusals name the slot holders
  and `--module`.
- A multi-process capture starts once and retires views that go stale
  meanwhile; a view's mount table is read once per scan; attach cells a
  candidate allocated but never linked are given back.
- In-kernel call-owner accounting no longer breaks under multi-core
  contention (it could halt all capture), and its state is disclosed in
  `evidence.kernel_control`; interface flags are published only as a finite
  class.
- `-o` refuses names that are not regular files (directories, `/dev/null`,
  FIFOs, sockets, symlinks) instead of replacing them, and keeps a previous
  trace file until the capture has attached; a closed stdout or stderr pipe
  no longer panics; Ctrl-C during startup is honoured without leaving
  temporary files; `inspect` of a target whose maps cannot be read exits 1
  instead of reporting no modules.
- `p11scope-discover --version`; release builds no longer embed build-host
  paths; hosted CI can run its manual release-preview job.
- A second SIGINT arriving within 100 ms of the first counts as one stop,
  not a second Ctrl-C, so a supervisor that delivers the signal twice no
  longer aborts cleanup.
- Refusing a writable `-o` directory now names who can write it, its mode,
  the missing sticky bit and the fix (`chmod g-w,o-w`).
- The profile live display redraws only when stdout is a terminal; into a
  file, a pipe or a service log only the final frame is printed, once, as
  plain text.
- Non-UTF-8 arguments no longer panic: path flags keep their exact bytes
  and `run` passes its command through byte for byte.
- `--cgroup` refuses a path that is not a cgroup v2 directory before any
  capture work, so capture and `doctor` agree.
- `doctor --extra-strict` passes a capable host: the three build-limit rows
  are listed as not counted, sysctl rows are `ok` when the process holds
  the lifting capability, and the verdict line no longer reads as if `run`
  cannot work.
- A BPF self-probe refused for lack of privilege is reported as missing
  privilege (run with sudo; `p11scope doctor` shows what the host allows),
  never as a seccomp-hazard refusal offering the override.
- Owned pauses chain: every confirmed stop installs a successor while the
  child is still stopped, so a provider's table publication is applied
  inside the causal cycle; a chain that ends with a table unpublished
  reports `PARTIAL` instead of running it silently unpaused.
  `attach_gap_ms` is no longer erased by deferred scans settled at process
  exit.
- `--cgroup`/`--system` captures load a 2 MiB discovery ring (about 2,260
  records) instead of 64 KiB, stage it into a bounded FIFO on every tick,
  wake on either ring, and read loop-end discovery loss fresh from the
  producer counters.
- An armed loader that never fired (zero hits) is no longer an observation
  gap: `loader_discovery` dlopen timing counts as a gap only when the
  loader actually fired.
- A live discovery frame runs under a 100 ms work budget and defers the
  rest of its work, in order, to the next frame; the stop flag is checked
  between items.
- Loader timing a full pause covered is `pause_protected`, not a gap:
  `loader_discovery` `dlopen_timing`, `initial_set_timing` and
  `initial_set_capture` each gain a `pause_protected` count, and the
  duplicate initial-set `skipped` entry is gone.
- Once probes are attached, `profile` and `trace` print one stderr line
  (`p11scope: capturing: N probe(s) attached; stop with Ctrl-C`), so
  scripts and supervisors wait for readiness instead of guessing with
  sleeps.
- Trace lines and `attach_failures[]` evidence escape target-controlled
  names and paths exactly like the terminal diagnostic and `inspect`.
- `profile` without `--duration` prints a one-line stderr notice that it
  captures until interrupted, matching `trace`.
- `-o -` means stdout for `trace` (and `run --trace`); `profile` refuses it
  as a usage error. No command ever creates a file literally named `-`.
- Stricter usage errors (exit 2): a repeated scalar flag, an empty-string
  option value, `--pid 0`, and a zero `--duration` are each refused naming
  the flag.
- On Linux 6.13+, every classic uprobe program keeps the task's kernel
  stack instead of the shared per-CPU private stack, fixing same-CPU
  preemption corrupting frames and halting capture with owner
  `start_key_mismatch`.
- The 6.9+ uprobe-multi endpoint programs opt out through their own empty
  `STACK_GUARD` program array, so sessions load on kernels that require
  program-array users to share the expected attach type.
- Each thread's in-kernel owner storage is created once and retained idle
  instead of allocated and freed per call, fixing refused calls under
  multi-threaded load with no per-call allocation on the hot path.
- `evidence.kernel_control.owner_poison` names exactly which owner
  bookkeeping invariant failed: `start_key_mismatch`,
  `start_count_mismatch`, `start_row_missing` and `directory_mismatch`
  sub-reasons beside `bookkeeping_failed`.
- The doctor `kernel.perf_event_paranoid` row is backend-aware: `ok` on
  uprobe-multi kernels (≥ 6.9) where paranoid gates nothing, keeping its
  warning and `CAP_SYS_ADMIN` lift on the per-probe path.
- Frame deferrals are counted in `scheduling.discovery_deferrals` as
  scheduling evidence, never a loss; only work still undone after the
  terminal drain is a loss.
- Queuing a polling rescan no longer forces `PARTIAL` by itself: only a
  rescan that finds a provider gained unwatched publishes a loss; a poll
  that finds nothing publishes nothing, and failed or retired polls are
  forgotten exactly once.
- On kernels before 6.8, providers on overlayfs are attached instead of
  refused. This covers containers on Debian 12, Amazon Linux 2023 and
  Container-Optimized OS, which previously captured zero modules.
  - The cause: `/proc/<pid>/maps` on those kernels names the backing
    layer's device, while the opened file names the overlay's device.
  - The check stays exact: p11scope accepts the file only when the kernel
    maps it at the target's device and inode.
  - `p11scope-discover` applies the same check, so it runs inside such
    containers, and its manifests work with `--manifest` there.
- A build compiled with the `unsafe-unvalidated-metadata` feature loads on
  uprobe-multi kernels (≥ 6.9) again. It failed there with `Invalid argument`,
  because kernels with the CVE-2025-40123 fix require every program sharing a
  program array to have the same attach type. The release build does not
  include that code and was not affected.
- The same feature build now loads on Ubuntu 5.15. Its
  `p11_entry_template_types` program exceeded that kernel's
  1,000,000-instruction verifier limit, because the types-only walk ran as a
  local subprogram the verifier re-explored per caller state. The walk now
  runs behind its own verified-once global, like the full template walk, with
  identical captured output. The release build does not include that code and
  was not affected.

### Qualification of this release

The runs below are pre-release evidence, not a claim that the final tagged
binary or source export passed these lanes. The public-command and Docker,
shared-layer, kind and fork-scope lanes ran on 2026-09-28 against candidate
`a7800dd`, using the static musl observer built by the official
`scripts/build-release.sh` path (SHA-256
`9da91f3a60c8404741303841fe2a02df77c4607768f0cdce454ad5730f1ed022`).
The release gate, privileged library suite, Knative lane and privacy canaries
built their own binaries from that tree. The later unsafe-feature verifier
fix has separate verification below; it does not retroactively change the
identity of the earlier artifact. The
[v0.1.0 GitHub release notes](https://github.com/mingulov/p11scope/releases/tag/v0.1.0)
record the exact tagged commit, hosted CI, final artifact checksums and any
qualification performed on those final bytes.

- `scripts/release-gate.sh --profile both`, fresh target directory: PASS.
- Public-command qualification (`scripts/qualify-public-cli.sh`: exact
  per-function counts for `profile`/`metrics`/`trace --pid`, `run` of a
  short-lived and of a `dlopen`ing child, a multi-thread exactness cell,
  `--system`, SIGINT publication, `-o` FIFO refusal): 12/12 on the host
  (Ubuntu 7.0.0-31) and 12/12 in virtme-ng guests on Ubuntu 5.15.0-187,
  6.1.188, 6.6.157, Ubuntu 6.8.0-142, 6.12.111 and 7.2.6.
- Privileged library suite (`scripts/run-privileged-lib-tests.sh`): 42
  passed, 0 failed on the host, on Ubuntu 5.15 and on Ubuntu 6.8. Five tests
  that need an external harness were skipped, the same five on each kernel.
- Container lanes on the host: Docker, shared image layer, kind pod,
  fork-scope and Knative scale-from-zero, all passed with exact counts.
- Privacy canaries (`scripts/verify-canaries.sh`): all 12 lanes OK, no
  leak.
- Overhead re-bench (`scripts/bench-overhead.sh`, host): all 15 observed
  samples valid; the numbers are in Known limitations item 9.
- `unsafe-unvalidated-metadata` 5.15 verifier fix (vng, root): the feature
  build's `doctor` program preflight passes on Ubuntu 5.15.0-187 and 6.8.0-142
  and on mainline 5.15.221, 6.1.188, 6.6.157, 6.12.111, 7.0.14 and 7.2.6. On
  Ubuntu 5.15 the pre-fix object fails at `p11_entry_template_types` with
  E2BIG (1,000,001 instructions processed). An unsafe `run` of a SoftHSM
  `pkcs11-tool -O` workload records identical template operations and
  per-function call counts with the fixed build on Ubuntu 5.15, and with both
  builds on Ubuntu 6.8 and mainline 5.15, with no event loss.

### Pre-release development history

Before this entry, this file described internal milestones (an early
schema-v1.2 MVP, a corrective lease/provenance lane that was later removed,
and the productization slices that led to schema v3). None of them was
released, and several of their statements no longer describe the product.
They are superseded by this entry and remain in the Git history of this file.
