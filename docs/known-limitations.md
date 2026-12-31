<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov -->
# Known limitations

v0.8.3, a fix release over v0.8.2, fixes KI-28, KI-37, KI-56 and KI-57, and
KI-01, KI-02 and KI-20 for the cases named there, and lists its own known
limits in the 0.8.3 section below. The 0.8.2 and older sections still apply wherever an entry
is not marked fixed. v0.8.2 fixed KI-44, KI-54 and most of KI-52; v0.8.1 fixed
KI-21 and KI-23; v0.8.0 listed no new limitation.

v0.7.3, a fix release over v0.7.2, started per-key tracking on `--system` without `--module`; v0.7.2 added inferred families, creation-template metadata and the `departed_use` fold. Prior entries retain their context.

New to p11scope? Start here:

- [Quickstart](usage.md#quickstart) — a throwaway SoftHSM token and your first observed workload, in a few minutes.
- [Current release limits](#known-limitations-in-083) — the limits in force for this release.
- [Troubleshooting](troubleshooting.md) — what a refusal or an empty capture means, and the fix.

Live capture requires a Linux x86-64 host with usable `uprobe_multi` load and
self-link capability under the current credentials, normally Linux 6.6+ or a
working backport. Capability is tested, never admitted by version. Missing
capability refuses with `live capture unavailable` or `live capture did not
start` before capture, output changes
or a user workload starts, including explicit `--attach-backend singles`.
Safe scoped Singles remains available on eligible hosts; PID Multi additionally
requires a proven kernel PID filter. Help, version, inspect, discovery, saved
report read/diff and genuine `inventory --capture scan` remain usable without
the live gate. Non-Multi live support may be reconsidered around 0.9.x; no
release commitment is made.

Strict scale and speed limits apply to captures actually using Multi. Eligible
scoped Singles stays correct, finite and disclosed in `observation.attach` and
`evidence.attach_backend`; it does not establish Multi performance coverage.
Readiness bounds are disclosed harness parameters, never a cold-start SLA.

## Known limitations in 0.8.4

<a id="ki-73"></a>
### KI-73: A library that came and went between two looks is not listed

p11scope looks at the programs from time to time. A library that a program
without a hook on its loader loaded after one look and unloaded before the next
is in no row, and its calls are not counted. The report cannot say which program
did this. `inventory` with several looks says so in a line of its own.

What to do: record with `run`, which hooks every program of the command, or name
the library with `--module`.

<a id="ki-74"></a>
### KI-74: On a server that gives two files one number, `inventory` can take one library for another

p11scope tells mapped files apart by the device and the inode number. Some SMB
servers, and some NFS ones, give two different files the same inode number. When
one program maps a watched library and another file with the same number from
such a share, `inventory` takes the places of the other file for places of the
library: it can keep the library as loaded in that program after it is gone, or
end the history of its sessions and keys because its places seem to have
changed. No line of the report says so. The calls are counted at the library
file itself, so a call of the other file is never counted as one of the library.

What to do: copy the library to a local disk, or mount an SMB share with
`noserverino`.

## Known limitations in 0.8.3

These limits are known in 0.8.3. The fixes in this release are listed
under 0.8.3 in the [changelog](../CHANGELOG.md); the older sections
below still apply wherever an entry is not marked fixed.

<a id="ki-67"></a>
### KI-67: On Linux 6.6 to 6.11 and RHEL 9 a hook on a container's library can crash the kernel (fixed; a layer that is not found gets fewer hooks)

These kernels have a fault: when a uprobe-multi hook on a file of an overlay file
system is removed after the container got its own copy of that file (`chmod`,
`chown`, `touch`, an update with `dpkg` or `apt`), the kernel does not find the
hook again, leaves it behind and frees its memory. Programs that use the library
are killed, and the whole machine can stop. p11scope 0.8.2 and 0.8.3 could set
this off when they ended.

p11scope no longer makes such a hook. It finds out whether the kernel has the
fault (from the kernel's own type information, not from its version; if that
cannot be read, it takes the fault for granted). There it sets the hook through
the file in the layer below the overlay, which the kernel always finds again.
p11scope looks for the layers as they are seen from itself, from the
first process, and from the program and up to eight of its parents, so also those
of an engine that runs in a container. It finds layers with shortened names, and
those on a file system that is mounted `noexec`.

What remains, on these kernels only: a layer that p11scope finds nowhere, for
example when it runs in a container itself and the folders of the host are not
there, or when the image is on composefs. Then

- with `--pid` and `--cgroup`, `run`, `profile`, `trace` and `inventory` use one hook
  for each function, for all libraries of the capture, if a program uses such a file
  at the start (for `run`: if the program or its loader is one). Removing each takes
  about 50 ms, so the end of a capture can take seconds to minutes. This is only done
  where the user may set such hooks;
- with `--system`, for a library that is found later, and with
  `--attach-backend multi`, only the library concerned gets no hooks, and the report
  names it. Use `--attach-backend singles` to watch it;
- without root there is one more such case, also when p11scope runs on the host: an
  overlay that covers its own lower folder, as `systemd-sysext` makes one of `/usr`.
  On Linux 6.6 to 6.11 and RHEL 9 a user with only the file capabilities gets no calls
  of the libraries there, all calls of the others, and a report that begins with
  `CALLS CAN BE MISSING` and names the library: run p11scope as root. With
  `--pid` RHEL 9 lets him set one hook for each function, and he gets the calls.
  As root, p11scope opens the layers below such overlays once: at its start on these
  kernels, when the first library on an overlay is met on newer ones, which can be in
  the middle of a capture. If it has to, it opens them in a private copy of the mounts
  that it makes for that moment and takes the overlay off in; the mounts of the system
  stay as they are. In a `chroot` whose root is such an overlay it does not do that,
  and an overlay that is put on its own layer later is not seen through: `--system`
  leaves the libraries there out and names them.

Other tools that use uprobe-multi on such a file can still crash these kernels.

Measured in virtual machines on 6.6.161, Ubuntu 6.8 and Rocky Linux 9.9: with 0.8.3
the programs were killed or the machine stopped, with this version neither happens,
also when p11scope is killed. The steps of `dpkg` were repeated by a script. 6.7 and
6.9 to 6.11 are named because of their source code; they were not run.

Since: fixed after 0.8.3.

<a id="ki-69"></a>
### KI-69: `inventory` can show no keys, sessions or mechanisms of a program that is busy at the start

In 0.8.3, when the program is making a call just as key tracking starts, the
report can show no key, session or mechanism table for it, or only some of the
rows. This happens with `--pid`, `--cgroup` and `--system`. With `--cgroup` it
can also say `calls without a proven provider load`. Call counts are right.
A call that runs longer than two seconds at that moment, as a slow
`C_OpenSession` or `C_Initialize`, brought it in every run; short calls bring it
now and then.

What helps: start the capture again, and if you can, start it before the
program does its work.

In 0.8.4 such a call no longer costs the program its rows. What stays:

- A session or key that comes out of the running call itself is not known. The
  report counts that call.
- If the running call may close sessions or remove keys (as `C_CloseSession`,
  `C_DestroyObject` or `C_Finalize`), the key history starts again when it has
  returned. Until then the report ties no use to a key, because the provider may
  already have given the number of a removed key to another one. Keys used until
  shortly after the return can be missing. The same holds when the thread ends
  inside the call.
  Each such loss adds one more row for a session or key that is used again,
  and the totals count every row. JSON marks the earlier ones.
- If a program gets a new key while another of its threads still removes a key in
  the same session, and both have the same number, uses of that number have no
  key until the number is given out or removed again, or the session closes. The
  report counts them among the operations without a known key.
- A program that is never without a running call, as a server with many busy
  threads, still gets no key and no session row while that lasts, and rows from
  that time can be missing for good. The key history goes on only at a moment
  when none of the program's calls is running. The report then says `partial`,
  "a call was running all the time, so some calls could not be tied to a key",
  and how many calls were counted without key details. 0.8.3 loses the same
  rows, but says only that key tracking stopped.

<a id="ki-60"></a>
### KI-60: Writing over a library file during a capture can break programs (fixed in 0.8.4, with the cases below)

A probe is one byte in the code of a library. When other content is written into
the same file (as `cp new.so library.so` does), a probe that is still there can
be in the middle of the new code, and a program that loads the file crashes or
gets wrong results. p11scope now takes its probes out before the first byte
changes, with every command: the program that writes waits in its `open` until
the probes are out, normally some hundredths of a second. When it has closed the
file, the file is read and hooked again; calls until then are missing, and the
report says so.

No probe is set in a library file while a program has it open for writing, however
long that is, also when p11scope sees the file for the first time. The report then
has the gap "a library file is open for writing; calls into it are not counted
until it is closed", and after about 5 seconds a line on standard error names the
library. A program that never closes such a file keeps its calls out of the
report; this can be so with a library that a program makes in memory
(`memfd_create`).

`touch`, a new mode and a new file put in place of the old
one, as package managers and `mv` do, hold up nobody.

A program that asks the kernel not to let it wait gets an error instead, and
does not write: `tar --overwrite` says `Resource temporarily unavailable`. It
works after the capture, or without `--overwrite`, which makes a new file.

The probes leave only after the write, normally within about a second, and
programs that load the file in that time can break, when

- p11scope has no `CAP_LEASE`. Root has it; with file capabilities or in a
  container add it to the others;
- the file system has no leases, as some network file systems. p11scope says so
  for this and for a missing `CAP_LEASE`, once on standard error;
- the capture runs with `run --pause never`, which holds up nobody. Here it can
  be some seconds until the probes are out; p11scope says so when it starts;
- the library is in a container, somebody writes into it not through the container
  but in the folders of its layers, and p11scope could not find it there;
- the library is below two overlays, one on the other, and somebody writes
  into it by its name on the middle one: only the file in the layer is
  guarded, not that name;
- p11scope itself is stopped (`SIGSTOP`) for more than 45 seconds, the time
  after which the kernel lets the writer go on
  (`/proc/sys/fs/lease-break-time`), or it needs more than 10 seconds to take
  the probes of one file out;
- p11scope is killed (`SIGKILL`) just then: the kernel takes the probes out
  within about half a second, but the program that writes does not always wait
  for that.

A program in a container that writes into a library of the image gets a copy of
it. The probes stay in the file of the image, which the other containers and the
programs that loaded it before go on using. When p11scope cannot find that file
below the overlay, it takes the probes out for all of them, normally for about a
second. No answer gets wrong, but calls are missing, and the report says so.

A program that is broken stays so after the capture: start it again. To be safe
in these cases, replace the file instead of writing into it.

Since: all versions before 0.8.4 have the fault in all cases; `inventory` left
its probes in the file until the capture ended.

<a id="ki-70"></a>
### KI-70: A manifest with wrong places can end the watched program

p11scope 0.8.3 checks that a place in a manifest (`--manifest`) is in the code
of the file, not that a function starts there. A hook in the middle of an
instruction can crash the program that runs it, and other programs that use the
same library file, also programs that p11scope does not watch. It can then even
say that its own probes are not the cause.

A manifest that `p11scope-discover` made for exactly this file is safe. p11scope
refuses it for any other build of the library. Do not use a manifest that was
changed by hand or that another tool made.

Since: earlier versions behave the same. A later version refuses such places.

<a id="ki-68"></a>
### KI-68: `--module` and `--module-only` alone can miss calls of the library you name

The safest way to count every call of one library is to let p11scope start the
program:

```sh
sudo p11scope run --module /path/to/lib.so -- your-program
```

This counted every call with every kind of library tested except two: p11-kit's
proxy, and a library that makes its table while it runs (see
[KI-57](#ki-57)). Those two need the second half of this repair, which reads
tables that are made while the program runs.

For programs that p11scope does not start, name the library once:

```sh
sudo p11scope profile --system --module /path/to/lib.so
```

This hooks only that library and reads its function table from the file before
the capture starts, so `--prearm-module` beside it changes nothing. It counted
every call of SoftHSM, NSS `softokn3` and OpenSC, also when the file
exports only one way to ask for its table (`C_GetFunctionList`, `C_GetInterface`,
`C_GetInterfaceList`, or the `NSC_`/`FC_` names of NSS). A table entry that is
not the exported function of the same name, as OpenSC's `C_GetInfo`, is hooked
at both places and counted once. Kryoptic was not re-measured. In the recorded
runs of this command with OpenSC and with NSS the report counted all 43 calls
and still read partial. The command does **not** help in these cases:

- p11-kit's proxy, and a library that makes its table while it runs: 1 of 43
  calls was counted with `profile` and `trace`.
- A library whose table leads into a library that is not listed: only the
  listed file's own calls are counted, and the report names the other library.

`--module-only` reads the table from the listed file too and hooks nothing
else. It counted every call above, with the same two exceptions.

What the report says, measured with a program that makes 43 calls:

- With a table made while the program runs or p11-kit's proxy, the report says
  partial and names the file.
- With a library that exports only the function that hands out its table, the
  report counts every call but reads partial: the slots stay count-only, so
  `trace` says that mechanisms and sessions of those calls were not read.

Since: 0.8.2 has the same limit for `--module-only`. 0.8.4 reads the table from
the listed file in `--module` and `--module-only` alike; tables made while the
program runs are still missed.

<a id="ki-61"></a>
### KI-61: `inventory --cgroup` can show what a program did after an `exec` at the program from before it

A program that replaces itself with the same program file (as interpreters and
daemons that restart themselves do) and then uses another library or another
key: `inventory --cgroup` can show the new library, and for about a second the
signatures made with the new key, at the program from before the `exec`. No line
in the report says so. When that earlier program leaves the report, a key row
without a program can stay. Call counts are not affected.

Measured with `--key-operations`, with every program replacing itself once: most
of the earlier programs showed the later library, and a few showed signatures of
the later key. Not affected, by the code: an `exec` into another program file.
`--system` and `--pid` were not tested.

Since: 0.8.2 shows the later library at the earlier program too. In two runs of
the same test it showed no signatures of the later key there; in 0.8.3 one of six
programs had 21 of them in each run. Planned for a later version.

<a id="ki-62"></a>
### KI-62: `inventory --key-operations` can stand still beside short jobs

When short programs that use PKCS#11 start and end all the time in what
`inventory --key-operations --cgroup` watches, for example jobs in containers,
key tracking can stand still for six seconds, for all programs, again and
again. Calls are still counted, but signatures made meanwhile have no key: a
program that signs all the time has only a part of its signatures under its
key, in several rows, and short jobs can have none at all. The report says
`joint audit made no progress` and gives the number of calls without key
details. Tracking goes on by itself with new rows, but a program whose first
calls came before its tracking began can stay without keys until the end.
After several such interruptions, or rarely after one unlucky moment at the
start, key tracking ends for the whole capture (`semantic lane stopped`). On a
very busy machine it may not start at all: in 1 of 20 short captures in a small
virtual machine with all processors busy, the report had all calls and said `key
operations: not available`.

How much is missing depends on how the jobs end. Measured with a program that
signs all the time:

- Beside short programs that end by themselves, one every 0.3 or 0.7 seconds, for
  four minutes: about 99 % of its signatures were under its key, in 14 to 48
  rows. The short programs had 23 to 31 % of theirs under a key, nearly all in
  rows that do not name the program; in 0.8.2 they had none.
- Beside jobs that are ended from outside in the middle of their work and whose
  cgroup is removed at once, as when containers are stopped, one every 0.7
  seconds, for 45 seconds: 67 to 180 of about 490 were under its key in four
  runs, and key tracking ended early in one of them.

`--system` shares this code. Beside 40 short programs, one after the other, all
500 signatures of another program were under its key in one row in 12 of 13 runs;
in one run, on a busy machine, 484 were, in two rows. `--pid` was not affected in
the one run made.

What helps: watch the program with `--pid`. If tracking has stopped, start the
capture again.

Since: 0.8.2 is hit more. In the first test it had 72 to 86 % under the key, in 7
to 18 rows; in the second one 3 to 11 signatures in five runs, and key tracking
ended for good in all of them. A repair is planned for a later version.

<a id="ki-63"></a>
### KI-63: A library changed in a container while programs use it

In a container, `chmod`, `chown`, `touch` or a write into a library makes a
changed copy of the file. Programs that run already keep the old file.

- `profile`: the calls of a program that loads the copy are missing until the
  copy is hooked too, mostly within a second or two. The report is partial then,
  with the reason and the name of the library. p11scope looks for this at growing pauses of up to 60
  seconds when a program with the old file cannot be read.
- `run`: see [KI-59](#ki-59).
- `inventory`: programs that run already and programs that load the copy are
  counted, but after a change during the capture later signatures have no key.
  A program with the old file has its calls and no keys. Start again after the
  change to get the keys of the changed copy. Before Linux 6.8 the calls that a
  program with the old file makes after the change are left out; the report
  says how many. On every kernel calls just before the change can be left out,
  too. The report says how many, but as calls "made after that".
- A copy that is written over while programs use it: under `inventory` calls
  just before and after that can be missing, also those of programs with the
  file before the copy. The report names them.

`trace` finds the copy as `profile` does.

Since: 0.8.3 and earlier left out the calls of the changed copy in `profile`,
and in `inventory` when the program with the old file had ended before the
change, or when more than 32 programs ran in the group.

<a id="ki-64"></a>
### KI-64: `profile` and `inventory` can give different numbers for the same work

The two commands follow programs and libraries in different ways, so their
reports can differ:

- Programs that nobody could read: both count them by one rule, also forked
  children and what a program starts in its place (`exec`), but `inventory`
  reads the programs in passes and `profile` each one soon after it started. So
  one of them can name a program that the other had read. With `--capture scan`, `inventory` is not told when a
  program ends and names only those that still ran at the end. In both, the
  count can be off, mostly by one too many, when a process number is used again
  at once, and when more than 4,096 programs end between two readings the
  report says how many it could not follow, which is an upper limit.
- Sessions and operations: after unusual courses, such as a call whose mechanism
  cannot be read or a session closed twice, the two can count sessions and
  operations differently.
- Long captures: `inventory` does not free the places of hooked functions when a
  library is gone (32,768 by default with `--system`). With many containers over
  a long time, new libraries can then be refused, and the report says so.
  `profile` frees them.

To compare two runs, use one command for both. For long captures, raise
`--max-endpoints` or start a new capture from time to time.

Found by reading the code; not all of these were measured.

Since: the places in long captures are the same in 0.8.2; the other points were
not compared. Planned for a later version.

<a id="ki-65"></a>
### KI-65: A gap about one program ends the key history of all programs

With `inventory --cgroup --key-operations`, when p11scope cannot be sure about
one program, for example one that closed its PKCS#11 library and goes on, the
key history of all programs ends and new histories begin after it. The uses of
one key can then stand in several rows, and some signatures have no key. Calls
are counted.

A program that opens its library again can stay without keys for that load. The
report says that its calls came before per-key tracking could start.

Not every closed library does this: beside a program that closed and opened its
library 20 times in 40 seconds, another one kept all its signatures in one row.

Since: in that test 0.8.2 had 398 and 728 of about 790 signatures under the key,
and key tracking ended for good once. A repair is planned for a later version.

<a id="ki-66"></a>
### KI-66: Other rare cases of `inventory --cgroup` around `exec`, ending programs and cut files

- A program that replaced itself with the same program file, when p11scope
  learns of it late or not at all: for about one scan the report shows what was
  read before the `exec`, and its calls are not counted.
- The row for programs that "go on with several threads after their main thread
  has ended" can count programs that were only just ending or replacing
  themselves, and can count one program twice. The row stays for the whole
  capture.
- A program that loads a library at every scan can keep others from being
  looked at. This needs some dozens of such programs.
- A library file that was cut short (truncated) makes every scan of the cgroup
  incomplete for as long as a program has it, and the report says so.

Since: the last case is older than 0.8.3; the others were not compared with
0.8.2. Planned for a later version.

<a id="ki-59"></a>
### KI-59: `run` can miss the first calls of a program that loads a changed copy of the library

In a container, a library file gets a changed copy when only its time, mode or
owner is changed. `run` stops a program that loads such a copy until the copy is
hooked. After one second it lets the program go on without that. p11scope looks
at this limit between two steps of its work, so on a very busy machine a program
can be stopped for longer. With 100 programs that started at once on a changed
copy, the longest start took 0.6 seconds.

Calls of a program are missing when the machine is too slow for the limit, when
p11scope has used up its allowance for looking at programs, or when the change
comes in the moment in which the hooks are set. The last happens mainly on
kernels before 6.8. The calls of a program that uses the file from before are
missing too when p11scope cannot open the storage of the container, as from
inside another container. The report says partial then, with the reason.

Since: 0.8.2 misses all calls of every later program in this case.

<a id="ki-58"></a>
### KI-58: `inventory` can leave out the calls of a program that starts among many others (fixed in 0.8.4 for a few programs)

Fixed in 0.8.4: when a few programs start during the capture and call right
after they have loaded their provider, all their calls are in their rows, also
when all processors are busy. Before, only the calls that were counted before
p11scope had noted the provider in the program were in its row, and the later
ones only in a gap ("the current physical owner is not proven for absolute
count range").

What is left: when many programs start at once on a busy machine, some of them
have no row for the provider. All their calls are then
in a gap that says "no mapping ties the caller to this module", with their
number, or at the library as those of an unidentified program. No call is given
to a wrong program, and none is counted twice; one exception is known: when a
start of another program (`exec`) takes so long that p11scope sees the new
program and settles the calls before the start is recorded, the calls made
before it can stand at the new program.

In a small virtual machine with kernel 7.4 and all processors busy, each of
three new programs had 3 of its 13 calls in its row before the fix and all 13
after it, in 6 of 6 runs. With 40 new programs, 1 to 10 of them had no row in 3
of 6 runs. When the machine under it had much other work too, 1 to 40 of the 40
had no row in each of 16 runs; the rows, the gaps and the calls of unidentified
programs together had all 525 calls every time.

A program that starts another program in its place (`exec`) within about a
second after a call, before p11scope has looked at it again, can also have that
call at the library, with its number.

What to do: look at the gaps for the calls that are not in a row, or start fewer
programs at once. `profile` did not have the fault that is fixed here; it was not
measured with many programs. Since: before v0.8.3. The rest is planned for the next version.

<a id="ki-72"></a>
### KI-72: `run` can end with an error when a thread of the program ends

While `run` stops the program to hook a library that it loads, it reads the list
of the program's threads. In 0.8.3 a thread that ends at that moment ends the
whole recording: p11scope prints
`observer-fatal[loop:discovery-pass]: pause: cannot read task N state` and exits
with status 1. The program itself runs on, but its calls after that are not
recorded. In a test with a program that starts and ends a thread around its
library calls, on Linux 6.12, this happened in a few of every 100 runs.

What to do: run the command again, or use `run --pause never`, which stops
nothing (then the first calls after a library load can be missed).

Since: earlier versions behave the same. Repaired in 0.8.4.

## Known limitations in 0.8.2

These limits were known in 0.8.2. They still apply wherever an entry
is not marked fixed.

`inventory` tells one program image from another by the
executable's device, inode and modification time, not by its path, so a
process that execs another hard link of the same file is seen as the same
program. Only native capture sees such an exec, and only for a process that
is already listed as a caller: one made between a process's scan and the
moment that scan pass is applied goes unseen.

<a id="ki-56"></a>
### KI-56: Calls of two containers of one image can count twice (fixed in 0.8.3)

Two containers of one image have their own path to the provider library, but
it is one file for the kernel. When p11scope hooked both paths, the kernel
reported every call to both hooks. The first call of each thread then
counted twice, and later calls could appear as calls the provider made to
itself. Measured: 4 calls reported for 2 made, and 160 for 80 when each call
came from its own thread. `inventory` with both files named by `--manifest`
listed each program's calls at both files, and
`inventory --key-operations` lost most key details of these programs.

This happened when the containers loaded the library after p11scope had
started, or when the files were named in advance (`--prearm-module`,
`--manifest`).

p11scope now asks the kernel whether files with the same bytes are one file,
and hooks one file once. All calls are then shown under one of the paths, the
one that was seen first. A container that changes its copy of the library has
its own file from then on.

The kernel cannot always answer, for example when the library lies on a file
system mounted `noexec`. The files are then hooked one by one as before, so no
call is lost, but a call can still count twice. The report is partial then and
says that provider files with the same bytes could not be compared. A question
that fails for a moment is asked again at once. When the kernel answers only
after both files were in use, they stay two in this recording, and the report
says that totals can count the calls of one of them twice. On kernels
before 6.8 the two paths can also carry one file number; without an answer from
the kernel such files are then left out until the capture ends, also when the
kernel could answer later, and the report names them as a gap. With
`inventory --system --identity-backend userspace` the kernel is not asked, and
the report says the same as when it cannot answer.

When you name both paths in advance and another file is put at one of them, the
file that was there before stays watched for the other container. The report says
that the path leads to another file and that calls into it may be missing. It
says so too when that container is stopped before the capture ends; a path that
is changed and removed again within about a second can be missed. When a
container is deleted whose library was in its own writable layer, its path
probably reads as leading to another file although nothing replaced it. With
`--pid`, when the process ends and its number is used again, the file can read as
changed.

Since: v0.8.1 behaves the same. Fixed in: 0.8.3.

<a id="ki-57"></a>
### KI-57: `profile --system` can show only the getter calls of very short tools (fixed in 0.8.3)

Fixed in 0.8.3: p11scope reads the function tables from the provider file
itself when it learns the file, or before the capture starts when the file is
named with `--prearm-module`. The first run of a provider that nobody named
still teaches p11scope the file, so its calls are not counted; the report
says so.

What stays: a file does not tell every table. One that the provider makes or
changes while it runs is still read from a running program, and so are the
functions of another library in a table: the file names them, but not where
they are. A table whose getter (`C_GetFunctionList`, `C_GetInterfaceList`,
`C_GetInterface`) is a function of another library is read from a running
program only. When only very short tools use the provider, such calls can be
missing. If a provider hands out another table than
the one in its file, calls of short tools that reach the functions of the file
are shown under the names of the file's table, which can be wrong for them.

The report says partial and names the reason: no program was seen receiving the
table, the search used up its allowance before the end of the file, the file
became shorter during the search, or it has more than p11scope reads from a file (1,048,576 filled-in words, 4,194,304
relocations, four tables that no interface names, 64 tables). With too many
unnamed tables the named ones are still used. In the last three cases calls of very short tools can be missing as in 0.8.2.

Haskoki 0.7.0.0 makes the tables of its interfaces while it runs. Its calls are
counted through the older table in its file, but that table alone does not
prove which function is which, so most of them are shown as `function #N
(unnamed)`. Add `--manifest` to get the names.

With Haskoki 0.5.0.0 it depends on the moment p11scope reads the program: in 9 of
10 runs of a test suite under `run` all functions had their names, in one run 495
of 505 calls were shown without. All calls were counted in every run. 0.8.2 showed
them without names in two of seven runs. `--manifest` helps here too. A repair is
planned for a later version.

Haskoki 0.9.0.0 has the tables of its interfaces in its file: in each of three
short test runs under `run`, all 518 calls had their names without `--manifest`.
In a full test run of 139,023 calls one had no name: `C_GetInfo` of its 2.40 table,
which is a function of its own there. `--manifest` names that one too.

Before that, p11scope read such a table only from a running program. Some
providers export only their getter functions (`C_GetFunctionList`,
`C_GetInterface`) and hand out the other functions in a table. A command-line
tool that lives a fraction of a second ended before the table was read, so
`profile --system` counted only its getter calls, also in later runs of the
tool in the same capture. Measured with Haskoki 0.7.0.0 and three runs of
`pkcs11-tool`, each about 0.15 seconds long: 3 calls shown of 36 made. The
report said partial and named the file.

`p11scope run`, and `profile --system` with a file from `p11scope-discover`
(`--manifest`), counted all 36 calls of the same three runs.

Since: v0.8.1 behaved the same. Fixed in: 0.8.3.

## Known limitations in 0.8.1

These limits were known in 0.8.1. They still apply wherever an entry
is not marked fixed.

<a id="ki-50"></a>
### KI-50: `run` on a heavily overloaded machine reaches a fast-growing process tree too slowly

On a heavily overloaded machine, `p11scope run` attaches to the
processes of a large, fast-growing process tree too slowly to reach
every one of them in time. In our test this was a 4-CPU virtual
machine with 8 CPU-burning processes. The deferred work is named in
the report, so the miss is never silent.

Since: earlier releases fail the same test; 0.8.1 makes `run` faster
here, but not fast enough under this load. Not measured again for
0.8.2. Fix: planned for a later release.

<a id="ki-51"></a>
### KI-51: A very short-lived child process on a busy host can be left unattributed

On a busy host, the calls of one very short-lived child process are
occasionally counted for the provider but not attributed to that
process. The report shows them as unbound use with the reason that
the caller exited. This was seen intermittently in a stress test.

Since: v0.8.0 behaves the same. Fix: planned.

<a id="ki-52"></a>
### KI-52: A provider's internal calls to its own functions are counted as application calls (fixed in 0.8.2 for call counts of `profile`, `trace` and `run`)

Changed in 0.8.2: a call that a provider makes to
another of its own probed functions on the same thread counts once, at
the function the application called, in `profile`, `trace`, `run` and
key-operation rows. `--count-internal-calls` (`profile` and `run`) shows
the internal calls as a separate count. Calls through another table or
provider still count separately.

Still true: `inventory` call counts count every probed entry, internal
ones included, because its probes see entries only.

v0.8.1 and earlier count the internal calls as application calls: NSS in
FIPS mode reads about twice the real number.

<a id="ki-53"></a>
### KI-53: A function table split across two memory mappings can be missed without a gap

Rarely, a provider's function table or interface sits across the
boundary between two adjacent readable memory mappings. p11scope then
reports no function table for that provider, or finds the table but
leaves the interface out, and in both cases files no gap or skip that
names the miss. Calls through the missed table or interface are not
counted. A provider's data rarely crosses a mapping boundary, so this
is rare in practice.

Since: v0.8.0 behaves the same. Fix: planned.

<a id="ki-54"></a>
### KI-54: A library loaded while p11scope closes its search for new code can stay partly unhooked (fixed in 0.8.2)

Fixed in 0.8.2: p11scope remembers every function it
left unhooked this way, tries each again
once the search is open, and forgets it only when its hook is attached. What is still
unhooked when p11scope stops following the process, or when the capture ends, is
recorded as an unresolved coverage gap. A process that exits first is recorded too.
Terminal output names it `live export hook`; version-3 JSON keeps the generic
`discovery subject` / `discovery unavailable` row. Neither gives a missed-call count.
A retry that fails also reports its own cause.

Before that, rarely, when a library loaded while p11scope was closing its
search for new code, some of that library's exported functions stayed
unhooked until the process loaded another library or was rescanned. A
process that loaded no further library kept them unhooked for the rest of
the capture, and calls through them were not counted. This was usually
reported as a partial pause, but not always.

Since: v0.8.0. Fixed in: 0.8.2.

## Known limitations in 0.7.3

These limits remain after the key-tracking fixes listed under 0.7.3
in the [changelog](../CHANGELOG.md#073---2026-12-06).

<a id="ki-48"></a>
### KI-48: A provider first loaded after key tracking starts is not key-tracked

`inventory --system --key-operations` without `--manifest` starts
per-key tracking once a provider has stayed loaded for 8 scans, over
the providers that stayed that long. A provider that a program loads
later, or one that was loaded for fewer scans when tracking started,
gets no per-key rows in that run. Broad inventory still records its
calls, mechanisms and API results, within its own coverage (its gaps
are listed in the report as usual).

This includes the new file of a package update: programs that still use the
old file keep their key rows, and those that load the new one get none.

The report names each such provider once, under `key tracking pending`
(under `semantic lane pending` when the key-tracking start was refused
and only the ordinary semantic lane started). p11scope looks once per
scan (about 2 s on an idle host, 10-15 s on a busy desktop), so a
provider that loads and unloads between two scans is never seen and
not named; one seen on any scan is named, also when it unloads again
before the run ends. After 256 named providers the report adds one row
with the number of further scan sightings (a provider seen on several
scans counts on each), not a count of providers.

A provider file that changes while tracking starts, or that cannot be
checked in time, is left out for the rest of the run and named once; the
other providers are tracked. If no provider is left, the next scans try
again. On an overlay file system (in a container) a file that is only
touched or deleted counts as changed. In the worst case, when files keep
changing, a start takes 5 s plus the time to load its programs up to five
times (four without `--key-sizes`), and one load can take 8 s or more on
a slow machine.

Start p11scope after the program has loaded its provider, and keep it
running for a little while, to get its per-key rows.

Since: v0.7.1 behaves the same. Fix: planned with the rework of discovery: providers join
one by one as they appear.

<a id="ki-49"></a>
### KI-49: Chromium signing runs report `discovery_truncated` and read PARTIAL, idle or loaded; some loaded Firefox runs do too

Every Chromium client-certificate signing capture reports the gap
cause `discovery_truncated` and reads PARTIAL, idle or loaded (10/10
idle; 10/10 and 5/5 loaded). Firefox runs without `--module` report
it in about 1 run in 8 under heavy CPU load; in Firefox it was not
seen idle.

When many short-lived processes start at once (Chromium starts many
helper processes even on an idle machine; Firefox does so under heavy
CPU load), the observer can briefly run out of its loader-tracking
slots. It counts the overflow and marks the run partial instead of
guessing. In the observed cases no calls were lost or miscounted, and
tracking resumes as processes exit.

Since: v0.7.1 behaves the same. Fix: planned with the rework of discovery.

## Known limitations in 0.7.2

<!-- p11scope-known-issues-v1
{"schema":"p11scope/known-issues/v1","issues":[{"id":"KI-01","test":true},{"id":"KI-02","test":true},{"id":"KI-03","test":true},{"id":"KI-04","test":true},{"id":"KI-05","test":false},{"id":"KI-06","test":true},{"id":"KI-07","test":false},{"id":"KI-08","test":true},{"id":"KI-09","test":false},{"id":"KI-11","test":false},{"id":"KI-12","test":false},{"id":"KI-13","test":false},{"id":"KI-14","test":false},{"id":"KI-15","test":false},{"id":"KI-16","test":false},{"id":"KI-17","test":false},{"id":"KI-18","test":false},{"id":"KI-19","test":false},{"id":"KI-20","test":false},{"id":"KI-21","test":false},{"id":"KI-22","test":false},{"id":"KI-23","test":false},{"id":"KI-24","test":false},{"id":"KI-25","test":true},{"id":"KI-26","test":false},{"id":"KI-27","test":false},{"id":"KI-28","test":true},{"id":"KI-30","test":false},{"id":"KI-31","test":false},{"id":"KI-32","test":false},{"id":"KI-33","test":false},{"id":"KI-34","test":false},{"id":"KI-35","test":false},{"id":"KI-36","test":false},{"id":"KI-37","test":false},{"id":"KI-38","test":false},{"id":"KI-39","test":false},{"id":"KI-40","test":false},{"id":"KI-41","test":false},{"id":"KI-42","test":false},{"id":"KI-43","test":false},{"id":"KI-44","test":false},{"id":"KI-45","test":false},{"id":"KI-46","test":true},{"id":"KI-47","test":true},{"id":"KI-48","test":false},{"id":"KI-49","test":false},{"id":"KI-50","test":false},{"id":"KI-51","test":false},{"id":"KI-52","test":false},{"id":"KI-53","test":false},{"id":"KI-54","test":false},{"id":"KI-56","test":false},{"id":"KI-57","test":false},{"id":"KI-58","test":false},{"id":"KI-59","test":false},{"id":"KI-60","test":false},{"id":"KI-61","test":false},{"id":"KI-62","test":false},{"id":"KI-63","test":false},{"id":"KI-64","test":false},{"id":"KI-65","test":false},{"id":"KI-66","test":false},{"id":"KI-67","test":false},{"id":"KI-68","test":true},{"id":"KI-69","test":false},{"id":"KI-70","test":false},{"id":"KI-72","test":false},{"id":"KI-73","test":false},{"id":"KI-74","test":false}]}
-->

The following limits are current for v0.7.2. Each entry says what you
see, when it happens, what to do, and when a fix is planned. Entries
marked as code-review findings were not reproduced live. Older sections
below retain their historical context.

<a id="ki-01"></a>
### KI-01: Calls into the p11-kit proxy itself can be missed under `run` (fixed in 0.8.3 for a short tool, with the cases below)

Fixed in 0.8.3: `p11scope run` holds the started program until the function
table that the proxy has just built is watched, so the calls of a short tool
into `p11-kit-proxy.so` are counted, as are those into the providers behind it.

Calls into the proxy can still be missing in these cases:

- The machine is very busy. A hold ends after half a second at the latest,
  also when p11scope needs longer. The report then says `pause: partial`.
- Several threads ask providers for their tables at the same moment. The holds
  end there, and the report says `pause: partial`.
- The program asks for new tables again and again. The holds have a limit, see
  below. The report then says that calls before the probes attach may be
  missing.
- The program closes a provider and opens it again. The new table can be taken
  for one that p11scope knows, and the first calls through it can be missing
  without a note.
- The program starts another program that uses the proxy. `run` holds only the
  program that it started itself, also after that one became another program by
  `exec`. The programs it starts are watched but not held.

To avoid them, point the tool at the real provider, for example
`pkcs11-tool --module /usr/lib64/pkcs11/libsofthsm2.so`.

The holds take time: about 30 ms each on an idle machine. p11scope holds the
program up to 17 times when it begins to watch, and again up to 17 times
when it later looks for new providers and the program asks for a table. New
tables add to that at most 200 holds and at most five seconds in one run.
p11-kit makes a new table each time a program asks for one, so a program that
asks many times reaches this limit.

Since: v0.7.1 in some runs. Fixed in: 0.8.3.

<a id="ki-02"></a>
### KI-02: A wrapper module loaded at run time can show zero calls (fixed in 0.8.3 for `run`)

Fixed in 0.8.3: a wrapper such as `pkcs11-spy.so` builds its function table
in memory. p11scope stopped watching that table when the program loaded one
more library, often within `C_Initialize`. It now goes on watching it for as
long as the wrapper is loaded, and `run` counts the wrapper's calls from the
first one. The cases listed in [KI-01](#ki-01) hold for a wrapper too.

In the other modes a wrapper can still be attached after a short tool has
made its calls. The wrapper then shows zero calls with a late-discovery note,
and calls on the provider behind it are exact. Name the wrapper with
`--prearm-module` when its first use matters. When the wrapper is attached,
the total counts a passed-on call at the wrapper and again at the provider
behind it.

Since: v0.7.1 behaves the same. Fixed in: 0.8.3 for `run`.

<a id="ki-03"></a>
### KI-03: A call can show as still running after a mid-call detach

`in_flight_at_end` may read 1, and counted rows may show `in_flight`,
although every call returned. This can happen when p11scope detaches
a module during that call; no gap is filed. It has been seen with
OpenSC without a reader and with the p11-kit proxy.

Since: v0.7.1 behaves the same. Fix: planned.

<a id="ki-04"></a>
### KI-04: Firefox client certificates under `run`

Calls from Firefox's own NSS copy can be missing for a whole run although
the TLS handshake completed. When they are caught, the signature that
proves the certificate cannot always be told apart from other operations,
because mechanism rows are not linked to functions. `run` with
`--module` naming the browser's provider was exact in the tested shape;
see KI-24 for default flags. Treat missing Firefox rows as unknown, not
as proof that no certificate use happened.

Since: v0.7.1 behaves the same. Fix: planned.

<a id="ki-05"></a>
### KI-05: Mechanism rows can be empty or incomplete

A run whose function counts are exact can show no mechanism rows. HMAC
used through `C_Sign` never gets a mechanism row. Function counts are not
affected.

Since: v0.7.1 behaves the same or worse. Fix: planned.

<a id="ki-06"></a>
### KI-06: `inventory --system` undercounts a slow, long-running caller

A program that calls its token slowly, about once a second, can be
undercounted, and the report does not always name the loss. Short-lived
tools, bursts, and `profile --system` totals are exact in the measured
shapes. `profile --system` totals stay exact.

Since: v0.7.1 behaves the same. Fix: planned.

<a id="ki-07"></a>
### KI-07: Signatures per caller need `--key-operations`

Default inventory shows which program used which provider. Operation
counts per caller, such as signatures, need `--key-operations`. This is by
design.

Since: by design. Planned fix: none; use `--key-operations` when per-caller
operations matter.

<a id="ki-08"></a>
### KI-08: Browsers started during `inventory --system`

A browser's child processes can appear by pid only, without a program
name. A browser that exits before the observer first attaches to it can
be missed with no row of its own. The capture reads PARTIAL. Start the
capture first and keep the browser open.

Since: v0.7.1 behaves the same or worse. Fix for the
program-name gap: planned.

<a id="ki-09"></a>
### KI-09: `sudo` does not work inside `run`

`run` starts the command with the kernel's `no_new_privs` flag, so `sudo`
and setuid programs inside it cannot gain privilege. Elevation happens
outside: `sudo p11scope run -- cmd`.

Since: by design since `run` exists. Planned fix: none for the privilege
boundary itself.

<a id="ki-11"></a>
### KI-11: Short-lived Chromium under `--system --key-operations` can miss key rows

Calls and digests are counted. The client-certificate signature and its
key rows can be missing, with a named gap. A long-lived Chromium is
covered; `run` with `--module` naming the browser's provider was exact
in our tests. See KI-24 for default flags. Keep the browser open when
those rows matter.

Since: v0.7.0 at least. Fix: planned.

<a id="ki-12"></a>
### KI-12: Heavily threaded callers on a small host lose events

On a small host, a program hammering its token from many threads can lose
a substantial share of events. Workaround: none; the loss is counted and named.

Since: v0.7.1 behaves the same. Fix: planned.

<a id="ki-13"></a>
### KI-13: Slow virtual machines can miss many overlapping short-lived children

On slow virtual machines, admission can fail to keep up when `run` starts
many overlapping short-lived children. Children not admitted in time are
not counted; the report names the gap. A miss the report ties to a
counter-slot replace — a second slot row for the endpoint, or a failed
replacement — inside the calls before the last re-attach has that
replace as its cause; timing the window exactly is follow-up work (see
the [mid-load plan rebuild](#a-mid-load-plan-rebuild-can-lose-first-calls-in-its-replace-window)
entry below). `--pause never` stops no child, so it loses more of their
calls. Workaround: `--pause auto` (the default), which holds each child at
its first map of a new file; the loss is counted and named.

Since: measured in a new test shape; v0.7.1 was not tested in that shape.
Fix: planned with the rework of discovery.

<a id="ki-14"></a>
### KI-14: Firefox RSA client-certificate rows can be lost

A Firefox run presenting an RSA client certificate can lose those per-key
rows while call counts stay exact. Per-key tracking now resumes after an
audit void (see KI-15), which may recover post-void rows, but this shape
is unconfirmed. Treat the missing rows as unknown, not as proof that no
signature happened.

Since: v0.7.1 behaves the same. Fix: planned.

<a id="ki-15"></a>
### KI-15: Low per-key coverage on busy hosts after an audit void

After an audit void, per-key tracking now resumes on fresh proof, with one
`joint_reentry_completed` row per recovered feed. Calls made during the void
window stay lost and counted. A feed with no fresh proof does not resume; a
stuck-degraded feed resumes once its cooldown is served and its session is
healthy, without waiting for another void. Staged calls discarded by a
stuck-session re-arm stay counted in the re-arm loss row; if the reseed itself
keeps staging into stuck audits, the feed degrades after the bounded streak
under a `joint_reentry_stuck_degraded` gap. Call counts stay exact throughout.
Rerun the capture when coverage matters; the report names the voided window and the recovered feeds.

Since: improved in 0.7.2; v0.7.1 never resumed after a void. Further
coverage work is planned.

<a id="ki-16"></a>
### KI-16: Inventory memory still grows slowly

Observer memory still grows slowly with process churn, even though exited
callers fold into per-module `departed_use` aggregates. The growth rate
depends on the host and workload. The growth shows in the observer's
peak memory.

Since: v0.7.1 behaves the same. Fix: planned.

<a id="ki-17"></a>
### KI-17: A provider first loaded after capture start can attach late under churn

On a host that starts many processes per second, a provider that a
running program loads after the capture started can attach late, or not
at all in a short capture. The calls before it attaches are not counted,
and the report names them. Use `--prearm-module PATH`
when first-use coverage matters.

In `inventory`, a program that loads the library in the short time between
the scan and the moment the probes are set is first seen by the next scan.
Nothing records when it loaded the library, so its row says that calls
before the watch started may be missing (`maybe_uncounted_before_ns`), also
when none are. The same holds for every program that was already running when
the probes were set and loads the library later: a scan without the library
does not prove that the program had not used it before.

Since: v0.7.0. Fix: planned with the rework of discovery.

<a id="ki-18"></a>
### KI-18: A key row can be lost when a process exits mid-call

With `--key-operations`, a per-key row can be lost when the process exits
between the PKCS#11 call's return and the observer reading its result.
The loss is named.

Since: v0.7.1 behaves the same. Fix: planned.

<a id="ki-19"></a>
### KI-19: Getter-only manifests can show extra skips

Getter-only manifests stay PARTIAL. On a small host an extra
`discovery unavailable` skip can appear. Counts stay exact.

Since: v0.7.1 behaves the same. Fix: planned.

<a id="ki-20"></a>
### KI-20: A late record can be credited to the wrong process after pid reuse (fixed in 0.8.3)

Fixed in 0.8.3: a record from the kernel is read only in a process that
had already started when the record was made. Two cases cannot be told
apart and are read as before: a pid given out again within the same clock
tick (10 ms), and, on a machine that has slept since the record was made,
within as long as it slept.

Found in code review, not reproduced live. Up to 0.8.2 export records
match their process by pid only, so after pid reuse a late record can be
credited to the wrong generation. Refusal marks no longer carry over: since
0.7.2 a retiring view prunes its refusal marks, so a reused numeric id
cannot contradict its successor's filings. Also since 0.7.2, gap
counting (a newcomer's gap closes at its exit, prune or finish sweep)
never reuses an id whose generation still has a committed carried
row. Separately, when a gone member's pid is reused, a queue-full consumed refresh used to be filed as unfinished instead of the dropped-work row; fixed in 0.8.0, it now files the dropped-work row. The run still reads PARTIAL with a named row.

Since: the pid-only match behaves the same in v0.7.1; refusal-mark
pruning and carried-row id holding are new in 0.7.2. The attribution half
is fixed in: 0.8.3.

<a id="ki-21"></a>
### KI-21: Calls completed just before stop can be missing on a very busy host (fixed in 0.8.1)

Fixed in 0.8.1: the stop-final pass restarts both the first-sight and
count-refresh traversals and finishes exact only when both sweeps
complete gap-free in the same read. If the budget expires first, the
incomplete sweep is reported as a gap and retained counts read lossy,
never silently exact.

Since: v0.7.1 behaves the same. Fixed in: 0.8.1.

<a id="ki-22"></a>
### KI-22: Counters miss calls made while a probe is being attached

Found in code review, not reproduced live. Calls made between the moment
a probe is attached and the moment its counter table is committed are not
counted as calls. The window is short. Since 0.8.1 each such call is
counted as a lost call start under its named cause, so the miss is no
longer silent.

Since: v0.7.1 behaves the same; named since 0.8.1. Fix: planned.

<a id="ki-23"></a>
### KI-23: `--provider-info` can drop unreadable facts without naming them (fixed in 0.8.1)

A provider, token or mechanism fact that cannot be read can be left out
with no row saying so. Treat absent facts as unknown, not as proof that
the provider does not report them.

Fixed in 0.8.1: every valid record whose fact the return could not read
counts the named `info_fact_unavailable` gap, one per record, in
`provider_observations.gaps[]`, the verbose gaps line and the coverage
total — no facts are synthesized.

Since: new with `--provider-info` in v0.7.2. Fixed in 0.8.1.

<a id="ki-24"></a>
### KI-24: Default `run -- chromium` can miss the browser's own provider

With default flags, other modules can take attach slots before Chromium's
own provider is discovered, and a browser started with no delay can make
its first calls before the observer is ready. The browser's signatures are
then not counted; the report shows the refusals.

Since: v0.7.0 behaves the same. Fix: planned with the rework of discovery.

<a id="ki-25"></a>
### KI-25: A no-module Firefox run sometimes reports a first-use gap for an exited child

A Firefox `run` with no PKCS#11 module sometimes reports a first-use gap for a browser child that exited before the observer finished checking its files. No provider calls are missed; the function rows stay empty as expected. The report carries the gap row for the exited child.

Since: v0.7.1 behaves the same. Fix: planned.

<a id="ki-26"></a>
### KI-26: A no-delay Chromium run sometimes reports an unreadable post-scan

A Chromium `run` started with no delay sometimes reports a `scan_unavailable` gap when a child process's memory cannot be read during discovery. The child may have exited. The report carries the gap row; counts for examined processes stay exact.

Since: found in v0.7.2 testing. Fix: planned.

<a id="ki-27"></a>
### KI-27: A folded key operation can lose its provider/application join

When the instance row behind a key operation folds, bounded join keys
(`folded_instances`, 4096 per module / 16384 run-wide) keep the key row
joined to its provider and application. Past those bounds only the drop
count survives: CBOM reports `keys_unjoinable` and concise text can read
as an unidentified provider. Treat the join as unknown, not as proof of
a different provider.

Since: new with the departed-caller fold in v0.7.2. Fix: planned.

<a id="key-sizes-canary-lp64-only"></a>
Assurance limit: the live `--key-sizes` sentinel canary covers LP64
only; ia32 is covered by host twins only. Treat that as a qualification
limit, not as evidence of an ia32 live-canary pass.

<a id="ki-28"></a>
### KI-28: With the p11-kit proxy, some `run` captures can show zero calls (fixed in 0.8.3)

Fixed in 0.8.3 together with [KI-01](#ki-01), which names the cases
that are left. Before, some `run` captures with the p11-kit proxy showed zero calls,
both at the proxy and in the total.

Since: v0.7.1 behaves the same. Fixed in: 0.8.3.

<a id="ki-30"></a>
### KI-30: A client exit can turn `profile`/`trace` PARTIAL with exact counts

On `profile --system` and `trace --system` (and `--cgroup`, and
`--mode metrics`), a client that runs and exits can turn the report
PARTIAL with `counting probes were retired mid-capture; calls in the retire window were not observed`, although no call was possible after
the exit and the counts are exact. v0.7.1 reported COMPLETE.

Since: new in v0.7.2. Fix: planned.

<a id="ki-31"></a>
### KI-31: Captures under provider-file churn can show zero calls

A `run` capture can show zero calls when its provider file is replaced
or touched while the observer attaches: the file-changed retry stages
an identity the next scan has already moved past, so the file is
rejected as changed and the provider never attaches. (Measured shape:
continuous replacement during attach.) v0.7.2 attached in 31 of 60 runs
against 16 of 60 for v0.7.1, but pauses the program longer.

Since: v0.7.1 behaves the same or worse. Fix: planned.

<a id="ki-32"></a>
### KI-32: `departed_callers` can read children+1

On `inventory --system` over a stream of short-lived children,
`departed_callers` can read one over the true child count (up to three
over in past runs), while the call entries stay exact. Cause: a child
that execs while the observer collects its evidence is retired and
re-minted for the same program image, so one child folds as two caller
identities. The split usually shows beside the gap `exec successor minted without a held predecessor`.

Since: new with the departed-caller fold in v0.7.2. Fix: planned.

<a id="ki-33"></a>
### KI-33: `profile`/`trace` under `--cgroup` can show lossy observation gaps

On `profile --cgroup`, fork children can be observed with gaps, so
their calls are missed; on `trace --cgroup`, observation can read
lossy or unknown. The gap class is named but the missed calls are not
counted.

Since: found in v0.7.2 testing. Fix: planned.

<a id="ki-34"></a>
### KI-34: A clean process exit can leave a counted discovery truncation

After a process exits, a benign provider-free exit looks the same as a
sparse-provider exit with the same metadata, so the report always
carries a counted truncation for the exit instead of settling it clean.

Since: found in v0.7.2 testing. Fix: planned.

<a id="ki-35"></a>
### KI-35: Firefox without a PKCS#11 module can read PARTIAL under `run`

Firefox under `run` with no PKCS#11 module can exit before the observer
finishes a discovery check. The report can then show a `process exited mid-flight` skip and read PARTIAL although no provider call was missed.
Treat that shape as a reporting artifact when no provider rows are
expected.

Since: v0.7.1 behaves the same. Fix: planned.

<a id="ki-36"></a>
### KI-36: A stop can drop the last inventory calls without counting them

Pressing Ctrl-C twice, or a stop that takes longer than about 13 s, can drop
the last calls from the plain usage counts of an inventory capture; the report
names the stop but does not count these. Calls that were read for the
mechanisms and key operations are counted since 0.8.3: those the report cannot
tell are one row, `N calls were read but could not be told when the recording
ended`. With `--key-operations`, entries still open at stop now dispose as
counted stop-loss in the gap instead of abandoning the finish.

Since: the inventory half behaves the same in v0.7.1; key-ops stop-loss
counting is new in 0.7.2. Fix for the inventory half: planned.

<a id="ki-37"></a>
### KI-37: `inventory diff` marks every user of a module changed when one caller folds (fixed in 0.8.3)

Fixed in 0.8.3: an ended program marks only its own application. The totals
of a library (`unbound_use`, `departed_use`) are shown on both sides and no
longer compared. Before, when one application sharing a provider ended, every
application sharing that provider read as changed.

Since: new with the departed-caller fold in v0.7.2. Fixed in: 0.8.3.

<a id="ki-38"></a>
### KI-38: A cgroup capture reads PARTIAL when a process in the cgroup forks

When a process in a watched cgroup forks after the capture started,
the report reads PARTIAL with `pid_descendant_gaps` counting one gap
per new process (`pid_descendant_gaps_admitted` shows how many of
them were then followed). Calls the new process makes through
providers that were already attached are still counted, and the
totals stay exact. The gap says only that the observer cannot prove
the new process used no other provider before it was first examined.
This applies to `profile` and to `profile --mode metrics`; metrics
reports show the gap since 0.7.2.

Since: profile behaves the same in v0.7.1; metrics did not show the gap there. Fix: planned.

<a id="ki-39"></a>
### KI-39: An `inventory --system` run can end PARTIAL when processes exit before discovery finishes

A short `inventory --system` capture can read PARTIAL when processes exit before the observer's first examination reaches them: the observer files a named short-lived-process gap counting the missed processes and the capture continues. Counts for examined processes stay exact.

Other `--system` PARTIAL rows lose no calls either: non-ELF mappings, the unused p11-kit closure library, and providers loaded after their hooks were attached are each named in the report, and none of them can hide calls.

Since: v0.7.1 behaves the same. Fix: planned.

<a id="ki-40"></a>
### KI-40: Pin-omission checks do uncharged work that grows with the capture

After a pin-omission gap, the check that re-proves healed windows walks every open window on each commit, and that work is not charged to the capture work budget. The work is in-memory only; on long churn captures it can delay the run without tripping the budget. The run's elapsed time shows the delay; the budget counters stay exact.

Since: new in v0.7.2. Fix: planned.

<a id="ki-41"></a>
### KI-41: On kernels without time namespaces, loader reuse and native per-caller binding are refused (fixed in 0.8.0)

On kernels built without time namespaces (`CONFIG_TIME_NS` off), freed loader-arm slots were not reused, so v0.7.1's limit of 256 arms per capture still applied there. Every first live per-caller binding was refused as `clocks_incomparable`; v0.7.1 bound those callers. Fixed in 0.8.0: absent time-namespace files compare as one shared clock origin, so freed slots are reused and native per-caller binding succeeds.

Since: the binding refusal is new in v0.7.2. Fixed in 0.8.0.

<a id="ki-42"></a>
### KI-42: A deferred loader re-arm that loses its generation files a permanent PARTIAL row (fixed in 0.8.0)

When a deferred loader re-arm lost its process generation before the retry landed, the observer filed the permanent `no unique attached loader context` PARTIAL row instead of retrying. Fixed in 0.8.0: the re-arm is re-stamped and retried on the next pass; the permanent row is filed only when the exit already accounts for the loss, in which case no retry could attach. The row stays named; counts stay exact for what was observed.

Since: new in v0.7.2. Fixed in 0.8.0.

<a id="ki-43"></a>
### KI-43: A process whose first scan is refused for changed mappings is never rescanned

In a live `--cgroup` or `--system` capture, when the first scan of a newly seen process is refused because its mappings changed during acquisition and the process is assigned an internal slot number previously used for a process whose scan found provider modules, p11scope does not rescan it, so its PKCS#11 provider stays unattached and its calls are missed unless another process keeps the same provider file attached. The run reads PARTIAL: the report shows `1 discovery step unavailable` and `discovery retries: 1`, but no retry happens. Inventory and collected modes do not reuse the slot and are unaffected.

Since: 0.1.0 behaves the same. Fix: planned.

<a id="ki-44"></a>
### KI-44: A late process that reuses a freed slot is missing from the late-arrival count (fixed in 0.8.2)

Fixed in 0.8.2: a reused slot counts as a new arrival.

Before that, in a live `--cgroup` capture, a process that joins the cgroup after the capture starts is not counted in `pid_descendant_gaps_admitted` (rendered `read only after they started`) when it reuses an internal slot freed by a process that exited. The run still reads PARTIAL in every case tested (64 of 64 live runs) because other gap causes are present, but the count of late arrivals in the report can be too low (often 0).

Since: 0.2.0 behaves the same, up to and including v0.8.1. Fixed in: 0.8.2.

<a id="ki-45"></a>
### KI-45: `metrics --system` and `metrics --cgroup` read PARTIAL on a busy host

On a busy host, a `profile --mode metrics --system` capture and a `--cgroup` capture that miss short-lived processes read PARTIAL with the `metrics short-lived scope` gap. Providers loaded only by those missed processes are never attached in metrics mode, because metrics never runs file learning. Counts for examined processes stay exact.

For the same reason, a program that was already running without a provider when a `--system` metrics capture started, and then loads its first one, is found only by a periodic scan. In one test with 243 processes it was found only after about 200 seconds. The text report says that this can happen; the JSON report has no field for it. `profile` finds such a provider sooner.

Since: new in v0.7.2; v0.7.1 read COMPLETE. Fix: planned.

<a id="ki-46"></a>
### KI-46: The prearm witness can keep its verdict and withhold the proof under heavy host load

Under heavy host load, rarely (about 1-3 runs in 100 in our loaded tests; v0.7.1 behaves the same) the prearm witness keeps its verdict and withholds the proof that no windows went unobserved for a run; call counts are still exact and the run is not reported as proven.

Since: v0.7.1 behaves the same. Fix: planned (the report will name why the proof was withheld).

<a id="ki-47"></a>
### KI-47: A burst of short-lived processes on a busy host reads PARTIAL with exact counts for observed processes

On a busy machine, a burst of short-lived processes started by other programs during a `--system` capture is reported as gaps for those processes; calls those processes made before p11scope saw them may be missing; the report names them as gaps and marks the capture PARTIAL; counts for observed processes are exact.

Since: v0.7.1 behaves the same but did not publish the count. Fix: planned.

### Retired-owner omission gap in multi-view runs

An omitted pinless row whose owner view already retired files a
conservative `lost its comparable pin` gap while any view is alive:
retirement drops the raw view link, so the live check cannot tell a
dead owner's rows from a live view's unattributed rows and discloses
the uncertainty. Noise only, never misattribution. When capture end
proves the omission transient — the same file re-pinned with the
identical opened identity and no per-module loss moved — the gap
settles to a `transient_pin_omission` proof note instead; without that
proof the conservative gap stands as before.

### Operation-length key sizes are experimental and need the full feature build

`--key-sizes` (with `--key-operations`) infers key sizes from
operation lengths. Length capture loads only in the full feature build (the minimal build
omits the length programs); when the sizes start fails — for
example a length program the verifier refuses — the journal retries
without sizes behind a `key sizes unavailable` gap and key rows
continue without operation-length sizes. The flag is experimental.
A live `inventory --pid --capture native --key-operations --key-sizes --verbose` capture over a sentinel-guarded sign+verify workload (pure
repeated 64-byte `K3YS1Z3CANARY!` guards around the S length cell and
the V buffers, marked message inputs) found the marker in none of the
JSON report, the event log, the verbose observer log or any of the 66
dumpable BPF maps owned by the observer (`bpftool -j` raw-cell scan
of a snapshot after the workload, including `EVIDENCE_START`), while
both RSA-2048 sizes published from `sign_output`/`verify_input`
evidence. The `EVENTS`/`DISCOVERY`/`INFO` ringbufs are not
bpftool-dumpable and are covered via the scanned outputs they drain
into; the task-storage identity maps are undumpable by bpftool; they
hold minted identity and epoch words only (no byte buffers). The
`CGROUP_FILTER` cgroup_array map answers per-cell lookup refusals
instead of values; the cell verifies the exact refusal shape, counts
the refusals (2 per run, one per filter bank) and admits them only on
`cgroup_array`, scans the keys, and checks every decoded row against
the map's `bytes_key`/`bytes_value` widths. Positive controls on
every scanner (an injected marker copy each must find, hex-encoded
for the map-cell path) and the mirrored size verdict keep the cell
non-vacuous; the committed cell is
`privileged_inventory_pid_key_sizes_canary_no_payload_leak`.
Live coverage is the S and V protocols on LP64; the remaining nine
endpoints ride the same adapters with exact read-set twins at the
host seam, and ia32 live lanes stay future work.

### ECDSA signature lengths publish the size class, never the curve

A 64-octet ECDSA signature is P-256, secp256k1 or brainpoolP256r1
(96-octet likewise P-384/brainpoolP384r1), so a length alone never
names a curve: unestablished EC rows read `EC 256-bit class`
(`ec_class` in JSON) and the curve name appears only beside an
established curve. Endpoints whose aliased names disagree on the
length shape keep the base pair and read `no length evidence`.

### Established key metadata can miss a repeated attribute past the eighth slot

Key metadata promotes a successful creation call's own observed
template cells to established facts. The observer retains only the
first eight template attributes, so a kind that repeats with a
different value after the eighth slot is invisible: on a provider
that honors the last occurrence, the promoted value is the earlier
one, not the effective one. Repeats inside the retained window flag
a conflict and never promote, and unseen fields on truncated
templates otherwise stay unknown with the named truncation reason.
A later `C_GetAttributeValue` read surfaces the disagreement as a
conflict rather than leaving the stale value established.

### Backgrounded observer ignores an early SIGINT

- What the user sees: an observer started in the background (`&`) inherits
  SIGINT ignored, so a SIGINT landing before its handler is installed is
  lost silently and the run continues until `--duration` ends instead of
  exiting promptly; without `--duration` it waits for a provider until
  one arrives. Present in earlier releases; 0.7.2 narrows the window to
  process start through argument parsing and the pre-install checks.
- Kernels/conditions: backgrounded launches without a terminal.
- Disclosure: this row.
- Workaround: stop it with SIGTERM, or send SIGINT again.
- Planned: documented limit; no further change planned.


## Known limitations in 0.7.0

The following limits were new or changed in v0.7.0. They are kept for
historical context; where 0.7.2 changes their status, the entries above
say so. Limits from [Known limitations in 0.6.0](#known-limitations-in-060)
still apply unless a subsection here says otherwise.

### Host-run observer cannot scan confined containers on SELinux hosts

On SELinux-enforcing hosts, an unconfined host process gets EACCES
reading `/proc/<pid>/maps` of `container_t` processes (measured
2026-11-11 on Fedora; the denial is dontaudit-silent, so no AVC is
logged), which covers the maps snapshots a host-run observer takes
of container targets. Prefer the container recipe on SELinux hosts:
`--pid=host` observer containers run as `spc_t`, which reads confined
maps and counts a confined victim exactly.

### Slot revival is same-target only

A retired attach slot revives only when the same provider target
returns: same-file churn reuses its slot, but a different newcomer
still consumes fresh lifetime budget, so distinct-file churn can
starve at the cap. A true retire-to-revive live cell (map, all
mappers exit, remap with same-index reuse) has not been run; 0.7.0
accepts the quarantine/revival probe plus unit twins as revival
evidence. General slot reuse across different targets is planned
for a later release.

### Changed-evidence revival at a full budget drops ticks

A provider that returns with changed evidence while the slot budget is
full drops that tick's candidate until the provider leaves, instead of
reviving onto its retired slot. Rare, self-healing and fail-closed.

### A provider file rewritten during a capture has a gap

When the bytes of a provider file change while a capture runs, p11scope
cannot tell whether the functions are still where they were. It checks every
file once a second, in `trace` five times a second (or as often as
`--drain-interval-ms` says), also when nothing happens. New
times or a new mode alone change nothing: the bytes are read again, in steps,
and the probes stay when they are the same. Other bytes take the probes out of
the file, and then the new bytes are read and hooked as a new file. A program
that opens the file for writing makes them leave before it writes, also when it
then changes nothing ([KI-60](#ki-60)).
Calls between the change and the check can stand under the old file. The
report shows the calls before and after the change apart, names the gap
between them, and reads PARTIAL. A file that is rewritten again and again is
hooked again after a pause that grows up to 60 seconds. A file that cannot be
read again keeps its probes, and the report says so. Other providers are not
affected.

In a container a change makes a copy of the file in its own layer. A program
that loaded the library before keeps the old copy, and when the bytes of the
new one are others, its later calls can be missing.

New times or a new mode make such a copy too, with the same bytes and the same
number as the old file. The program that loaded the library before is counted
on. A program that loads the copy is counted from the moment in which p11scope has
hooked the copy too; for that it first reads the programs with the old file
again. The report is partial then and names this. Two files are followed under
one number, the library and its copy: a third one is refused with a reason.

The file is not hooked again on kernels before 6.6. With `--module-only` a
listed file is read and hooked again once its new bytes hold still, and the
report keeps the time without hooks as a gap. A file named with `--prearm-module` or a manifest
loses what these add to an ordinary scan, and a function table that was known
only because a process had asked for it during the capture is hooked again only
when a process asks for it again. A package upgrade puts a
new file in place of the old one and does not change the bytes of the one in
use.

`inventory` reads a file again when its times, its mode or its number of links
changed. Until the reading ends, calls through that file are held back, and
then reported under their program. If the content is different, the calls since
the last moment at which the file was known to be the old one are in a gap that
names the program. Each look at the calls waits up to a tenth of a second for
such files, so a library of usual size is told apart even when it is touched
all the time. Only a very large file, or one touched again every few
hundredths of a second, is not read to its end; its calls then stay held back
until the end of the capture. The end waits up to two and a half seconds for
all such files together, and a second stop signal ends that wait at once. Then the
calls are put in a gap, which names the process and says that the file could
not be read again in time. The gap of a file that cannot be read at all says
so. If the content is changed and changed back between two looks at the file,
p11scope does not notice it. On an overlay file system the second reading would
prove nothing, because the kernel shows two files under one number there: any
change of the metadata counts as a change of the file.

### Copy-up in-place truncation

A spanning capture now attributes both sides of a container copy-up,
but one shape stays a counted gap: a provider file rewritten in place
(truncate plus rewrite) while mapped reads `unresolved`, with the
disclosed gaps `Could not read file magic` and `no comparable pinned
identity`, single-instant edges, and nothing attached. That output is
honest; folding the undigested record into the same-key digested
record is planned for a later release.

### Same-namespace subreapers shown as launcher

Init, the systemd user manager, container inits, pid-namespace
boundaries and kernel threads are never shown as the launcher. But a
subreaper in the same pid namespace (`tini -s`, s6/runit,
`--pid=host` runtimes) exposes no `/proc` flag, so the walk cannot
tell it from the process that launched the caller and shows its real
name honestly instead of guessing. Reparented callers report the
first-call parent or the counted `launcher exited before read` gap;
an init-only parent shows the systemd unit beside it.

### Per-key rows partial under heavy threading

Totals stay exact when many threads share one provider, but per-key
rows may stay partial: in the 8-thread sign cell, rows plus the named
race buckets (`unbound`, `key_join_lost`) equal the ledger exactly in
every run, while the single-thread control lands every call in one
row. Fixing the per-session key-join race is future work; read the
rows with the race buckets.

### System-wide captures stay PARTIAL under process churn

A `--system` capture on a machine with process churn reports PARTIAL
with `pid_descendant_gaps` and `{discovery subject, discovery
unavailable}` skips: that verdict is true (newcomers the observer
never admitted, or discovery deferred by racing exits), not noise.
Owned-provider counts stay exact with zero loss counters; the PARTIAL
names the unadmitted newcomers. The `capturing:` line comes when the
programs that run already have all their hooks. With many programs
(`--system`, `--cgroup`) it comes after half a second at the latest,
and the rest follows. The report carries that window as
a counted gap when the rest added counting
coverage (a new plan slot), whose calls before it attached were not
counted. The hooks that only see which function list a program gets count no
calls; a program that asks for its list before they are set makes the report
partial, with that reason.

Every call the counters recorded for a process is in its count, also the
first one, which usually fetches the function table (`C_GetFunctionList`,
`C_GetInterface`). Versions 0.7.2 to 0.8.1 left that call out for processes
that started after the capture, so counts of such processes are one higher
now.

### A leader exit retires sessions even while other threads live

The observer learns of an exit from the leader thread, so a process
whose leader exits first (for example `pthread_exit` in `main`) has
its sessions counted closed at that point even though worker threads
keep calling. Their later events reopen the process: session numbering
continues where it left off, calls on the retired sessions still print
their `sess#N` label, and closes of the retired sessions match
silently instead of counting unmatched, because the close was already
counted at retire. At most 1024 retired sessions are remembered for
this; past the cap entries evict (lowest key first) and their late
calls lose the label while their late closes read as
`unmatched closes` again. Operations still in flight at the retire are
dropped with the retire, so a surviving thread's later operational
call on a retired session counts an orphan operation rather than
attributing a mechanism.

### Long captures go blind to new processes once the 262,144 identity budget is spent

Every process the kernel links consumes one of 262,144 lifetime
identity tickets, and v0.7.0 never recycles a ticket: the budget is
per capture, not per live process. On a host starting about 20 new
processes/s the budget lasts about 3.6 hours (about 14 hours at 5/s);
from then on every new process is invisible — its calls and fork
records are not captured, providers loaded after that point never
attach, and the newcomer queue stalls. The earlier measurements below
were taken on the old 16,384 budget and are kept for comparison: a 2 h
soak on the reference host spent it at +12–16 min with 168,027 refusals by the
end (11 late providers, live and calling, absent from that capture
while a fresh `inventory` attached them; 66 pending newcomers, oldest
wait 115 min), and a 6-minute desktop capture at 200 new processes/s
spent it 63 s after `capturing:` with 57,221 refusals.

Disclosure, all at default verbosity: the first refusal prints
`p11scope: kernel could not give a process an identity (N refused so
far; lifetime budget of 262144 identities spent); ...`; the loop-end
`p11scope: longrun:` line carries `identity_budget_exhausted[...]` and
`newcomer_queue_stalled[...]` findings with counts instead of `clean`;
the stalled `p11scope: timing: newcomer queue:` line prints; the
coverage line names `N process identity refusals (lifetime budget
of 262144 identities spent)`; the JSON report is PARTIAL with
`kernel_control.identity_unavailable`,
`identity_budget_exhausted: true`, and the `newcomer_queue` counts.

Workaround: bound the capture (`--duration`). Ticket recycling
(bank/incarnation reuse) is planned for
a later release. This supersedes the v0.3.0 DR-06 rate wording ("about an hour
at 5/s") for v0.7.0.

### A provider first loaded after capture start can attach late, or never, under churn

> 0.7.2 status: see [KI-17](#ki-17). The rest of this entry is the
> historical 0.7.0/0.7.1 description.

On a host with steady process churn (measured: about 20 new
processes/s), a provider first loaded by an already-running program
after the capture started can take tens of minutes to attach, or not
attach in that run at all. Admission serves a fraction of one new
process per second against about 20 arrivals per second, the refresh
queue stays full, and old waiters sit pending for tens of minutes.
Measured: one run counted 0 of 1,197 calls on the late provider, and
a scale cell joined 0 of 309,861 calls. Missed calls are shed with
exact counts and named causes, never silently dropped.

Avoid it with `--prearm-module PATH`. A newcomer-priority
scheduling fix is planned
for a later release.

### Manifest captures at very large endpoint counts shed calls in v0.7.0 (fixed in v0.7.1)

An `inventory --system --manifest ...` capture watching around four
thousand endpoints or more (measured at 4,097 with `--max-endpoints
8192`) could shed calls with exact counted causes while per-endpoint
detail stayed empty, and the run could exit nonzero. This was a known
bug in v0.7.0, not a host problem: a late provider at that scale could
end with zero of its calls joined. The shed counts were exact, never
silent; smaller scopes were unaffected. Fixed in 0.7.1: library-handle
pins go through one bounded table per lane with a single acquire step,
and count manifests reserve their rows before member scans, so a
capture over its handle budget waits and retries instead of starving
pins.

### Observer memory grows under heavy process churn

Fixed in v0.7.0: the capture file caches are now capped and the scan
pin layer is restored on every live rebind instead of stacking, so
observer memory no longer grows per short-lived process under churn.
Fifteen-minute churn soaks stay flat: peak (VmHWM) 368 MB on the musl
static observer and 322 MB on glibc (pre-fix peaks on the same soak:
710 MB and 1,837 MB).

Pre-fix measurements, kept for comparison: a long `--system` capture
on a host that starts and ends many processes used more memory over
time: about 35 to 50 KB of peak memory per short-lived process once
the observer's process-identity budget was spent. On a 5-vCPU, 10 GB
test VM with about 700 new processes a minute, the observer's peak
(VmHWM) was:

| Capture, 61 min | Peak during capture | Flat from |
| --- | --- | --- |
| `profile --system` | 906 MB | minute 55 |
| `trace --system` | 977 MB | minute 55 |

`trace` rose to about 1.13 GB once more at the end, while it wrote
its output. Twenty-minute captures on a 3-vCPU VM reached 650 to
720 MB. Whether and how fast it grew depended on the host and on the
callers' binaries: on the same 5-vCPU VM, callers built as non-PIE
executables kept the observer at 110 to 330 MB. v0.6.0 behaves the
pre-fix way. Plan for about 400 MB of observer memory for a
quarter-hour system-wide capture on a busy host; `--pid`, cgroup and
`run` captures of a quiet scope stay far below that. Since 0.7.2 the
inventory observer bounds the caller rows it retains on long captures:
exited callers fold into per-module `departed_use` aggregates instead of
holding their rows open. This stops caller churn itself from filling the
caller budget, but it does not make observer memory constant. Memory still grows
slowly on long, busy system-wide captures; the rate depends on the host
and workload, and shows in the observer's peak memory.
A tighter bound is planned for a later release.

### Short-lived programs that nobody could read

Programs that end before p11scope can read them are counted, and named by
process number, but not attributed: `unseen_programs` in the report of
`profile`, `trace` and `run`, and the row `programs not read` of
`inventory`. Exit-time
verdicts (`mapped`/`unknown`, plus `STATIC HINT` identity hints under
`--track-short-lived`) classify them, but full per-caller call
attribution below the discovery floor is still planned.

### One-shot tools under `--system`: first use missed, later runs caught

Under `profile --system` (and `trace --system`), kernel file-open
learning catches the second and later runs of one-shot tools
generically (any vendor, any path, no lists): the observer watches
file opens, proves opened files from their own held bytes, and
attaches providers for all later processes. The learned provider is
listed with its path, the program that first loaded it
(`first_loaded_by`), and its missed first use as an unobserved
window; the capture stays `PARTIAL` with the fixed learned-file gap
row. The first use itself is still missed. Learning covers detailed
`profile`/`trace` under `--system` only (cgroup, pid, inventory,
counter and `--mode metrics` scopes keep their existing gaps), needs
privilege for
fanotify filesystem marks (a capture without it keeps today's gaps
and files the unavailable-learning gap), caps at 32 learned files per
capture (named aggregate refusal beyond), and cannot see providers
only on filesystems invisible to the observer's mount namespace (such
as a container-private tmpfs): those stay unknown, never guessed.
Pass `--prearm-module PATH` for a known provider file when first-run
coverage matters.
In metrics mode, short-lived-process loss reads PARTIAL; see
[KI-45](#ki-45).

`run` learns the same way from its own tree, without fanotify: the
observer watches its owned descendants, proves a mapped provider
file from a live scan, and attaches it by file identity for every
later mapper. Its `first_loaded_by.exe` is the same `/proc/<pid>/exe`
link, read for the proving member through its retained pidfd (the
scan view's, or a stopped member's own while it is stopped) at scan
time and bracketed the same way; staging never re-resolves a bare
pid. Unless `--pause never` is given, a run member
is also stopped the first time it maps an executable file the
capture has not seen yet: the observer proves the file, attaches a
provider's probes, and resumes the member before it runs any of that
file's code, so the first mapper's calls are observed too. Each
distinct executable file costs one short stop for the first member
that maps it (measured: 12 stops for ten python workers); a hold
that cannot attach, and a stopped member the observer cannot pin or
place in the run tree, resumes after a limit of 1 s from its kernel
stop and files the learned first-use gap row. The limit is checked
once per pass of the observer, so on a busy machine the stop can last
longer. So does a member whose
maps or stopping file could not be read, and a member moved out of
the run cgroup while stopped (it resumes at once). The stopping
mapping is matched exactly (same range, and in the hook's own device
domain the same inode); on another device it counts only on an
overlay mount, and opened by path rather than through `map_files`
(which needs `CAP_CHECKPOINT_RESTORE` or `CAP_SYS_ADMIN`) it must also
be the stopped inode; otherwise the stopping file stays unproven and
the row is filed, also when another mapped file holds the member for
its provider. The observer reads the stopped member's `mountinfo`
after its maps (the whole file, up to 4 MiB, keeping only FUSE and
overlay device numbers). If the watchdog is
lost, every held and pending member resumes at once, with the same
row when its provider was not attached yet, or when a provider a stop
staged has not attached yet (no later mapper is stopped for it once
the stops are off). That check counts doubt as unattached: a staged
provider whose slots have since left the attach plan (its last mapper
exited) also files the row then, so a lost watchdog can add one
first-use row for a provider whose calls were all observed. When the
stops end (capture end or a lost
watchdog) the observer switches the hook off, then waits one RCU grace
period for hook calls already running before it resumes anyone: one
update of a private map-in-map (it returns only after the kernel's
wait for running BPF programs, on every kernel and CPU count), or
`membarrier` when that update is refused. Only when neither wait is
proven (or the switch-off write itself failed) does it fall back: it
reads each pending member's maps before the resume (which waits out a
hook call inside that member's mapping; that read is not interrupted
by its deadline while the mapping is blocked), yields 20 ms and scans
the table once more, and then ends the watchdog by its sweeps instead
of in order, so a stop that still lands is resumed within 1.6 s; on
such a host those sweeps also resume a member stopped on purpose (job
control). That bound needs a live watchdog: after a lost watchdog
no sweep remains, so a stop that lands after those capture-end
rescans is not resumed; send it SIGCONT, as after a kill of both. In the microseconds
between a member's resume and the withdrawal of its row, a file it
maps first is not stopped (the kernel keeps one row per process) and
that refusal is not counted; the owned-tree watch still learns the
file, but when another member's stop already staged it, its first-use
row can be missed. A staging the
learned-file cap or the pin budget refuses resumes the member at once,
beside its refusal row. Measured on the local host under 8 extra
CPU burners: ten sequential python workers loading SoftHSM observe
60 of 60 calls in 5 of 5 runs (0 of 60 before), five workers with a
2 s hold 30 of 30 in 5 of 5 (29 of 30 before), and the pkcs11-check
smoke suite under plain `run` reaches default call recall 1.0 (42 of
42 oracle calls; 0.81 before). Without the stop (the stop object
refused by the kernel) the first mapper's own calls
may still be missed and the learned provider lists its missed first
use as an unobserved window; the capture stays `PARTIAL` with the
same fixed learned-file gap row plus descendant gaps for members
that retired before admission. `--pause never` makes no stop at all, for
the command or for a member, with the same possible misses and no
gap row for the missing stop (the option is the reason). Members too short-lived to scan at all
(a few milliseconds) stay counted in `pid_descendant_gaps` like the
other never-admitted members. A job-control shell in the run tree
can see its child briefly stopped (`CLD_STOPPED`). The stop and its
`SIGCONT` act on the whole thread group, so other threads of a stopped
member see the same interruption: a blocking call without `SA_RESTART`
semantics, such as `epoll_wait`, `semop`, `sigtimedwait` or a socket
read under `SO_RCVTIMEO`, may return `EINTR` once after the resume. An observer
killed with SIGKILL (or aborted) leaves its stopped members to the
run's watchdog, a separate process in its own session outside the
run cgroup, holding only `CAP_KILL` (plus `CAP_SYS_PTRACE` when
`/proc` is mounted with `hidepid`, as `ProtectProc=` does, so it can
still see members of other users) and no-new-privileges (a failed drop
is printed under `-v`), that sends
SIGCONT to every stopped member of the run tree (any stopped thread
counts, also after the main thread exited) except the direct child (a bounded walk: 256 cgroups, 8 levels, 4 MiB
per process list), in sweeps scheduled up to 1.6 s after the death (a
slow sweep delays the later ones; measured 0.2-0.5 s under load); that sweep also
resumes a member stopped on purpose, and does not see a member moved
out of the run cgroup. Only a kill that takes the observer and the
watchdog together (`pkill -9 p11scope`, a kill of a cgroup holding
both, or the OOM killer) can leave a member stopped; send it SIGCONT.
A suspended or hung observer (Ctrl-Z left in the background) is not
dead: a member held at that moment stays stopped until the observer
runs again (`fg`). No heartbeat covers that case: a missed-heartbeat
timeout would also fire on a live observer that is only slow on a busy
host, and the watchdog would then resume a held member before its
probes attach, without the first-use gap row. A stopped member's
file on a FUSE mount (`fuse`, `fuse.*`, `fuseblk`, `fuseblk.*`, by the
device numbers its `mountinfo` lists) is not opened, because its
server may itself be a stopped member: that member resumes at once and
the learned first-use row is filed. Two FUSE cases are still opened: a
neighbor file on an overlay whose layer is FUSE (its row names the
overlay device), and a FUSE superblock not mounted in the member's
namespace (lazily unmounted, or reached through an inherited
descriptor); such an open can block like the next case. Two more
blocking opens remain: the owned-tree watch, and the frame-admission scan
of a member that maps a provider file, open a FUSE-backed provider on the
capture thread, so if that file's FUSE server is a run member stopped
at the same moment (at its own first map of a new file), the open, and
with it the capture loop and every hold bound, waits for a server that
only that loop would resume. Recover with `kill -9` of the observer; the watchdog
then resumes every member. On an overlay
filesystem a neighbor executable whose backing identity differs from
the one `maps` prints costs one more short stop for its first mapper. The 32-file per-capture cap is shared with system file
learning. Of the 256 loader contexts, 8 stay reserved for the direct
child's exec chain: member arms past 248 refuse with the named reserve gap
(their later calls still land via file-identity probes once the file
stages), so a fork burst cannot spend the child's own re-arm
contexts.

### A learned provider's function table is read a little later

File learning hooks the exported functions of a new provider file at
once. Applications call through the function table, and an entry there
can lead to another function than the export of the same name (in
OpenSC 1 of 68 entries does, `C_GetInfo`; in SoftHSM none). A process
that opened the file is therefore scanned for the table right away, and
again until it was read. Calls through such an entry before that scan
are not counted. The `learned provider file` gap `the function table of
a learned provider file was read late or not at all; calls through it
to functions that are not exported may be missing before that` names it.
Since 0.8.3 a table that stands in the file itself is read from there, and
its functions are hooked at once. As long as no program was seen receiving
its table, the gap is `no program was seen receiving the function table of a
learned provider file; calls through another table than the ones in the file
may be missing`.

Where such a file exports only its getter (`p11-kit-trust.so`), a child of the
started command has all its calls counted, but the functions stay unnamed
(`function #2 (unnamed)`): the names need a program that is seen receiving the
table, and that is watched only for the started program itself.

### File learning sees only the observer's mount namespace

Learning marks come from the observer's own mount table
(`/proc/self/mountinfo`). When the observer's mount namespace differs
from pid 1's — a Docker or Kubernetes observer with `--pid=host`, or
the host watching rootless podman — filesystems outside the
observer's namespace are never marked, so providers opened only
there are never learned. The capture names this scope limit with the
`learned provider file` gap `file learning cannot see filesystems
outside the observer's mount namespace; provider files opened only
there were not learned` (never silent); in-namespace learning still
runs, and ordinary discovery and call counts are unaffected. Marking
through pid 1's mount table is future work.

### FUSE and other zero-fsid filesystems cannot be marked for learning

Since kernel 6.8, `FAN_MARK_FILESYSTEM` on a filesystem with a zero
fsid — FUSE mounts such as GNOME's gvfs and portal mounts — fails
with `ENODEV`, so those filesystems stay unmarked and providers
opened only there are not learned. The unmarked filesystem files the
unavailable-learning gap, which makes desktop `--system` runs
`PARTIAL` for learning only: ordinary discovery, call counts and
attribution are unaffected, and busy desktops are usually `PARTIAL`
already for process churn. There is no per-filesystem workaround;
passing `--prearm-module` covers a known provider regardless of
learning.

### A PKCS#11 module copied into /dev is not learned

A PKCS#11 module copied into /dev (devtmpfs) is not learned by file learning.

### A provider installed through a writable mapping re-proves at the next 30 s flush

File learning suppresses repeat opens of a proved-negative file with a
kernel ignore mark that any modification clears — except a write
performed purely through a shared writable `mmap`, which sends no
modification event. A provider installed that way over a previously
negative inode keeps its stale mark until the periodic ignore-mark
flush (every 30 s), and is re-proved on its next open after the flush
(the mapping write moves the file's ctime, so the next open is a new
generation). The blind window is therefore at most one flush period
plus the wait for the next open; a provider rewritten through a
mapping and opened only inside that window is learned at its next
open after the flush. Ordinary `write`/`truncate` installs re-prove
on their next open with no window.

### Kernels before 6.12

Per the owner's 2026-11-08 ruling, specific pre-6.12 edge cases are
documented, not fixed: the pre-6.8 overlay maps-key split (a
provider's maps rendering unproven; callers mapping it may stay
unbound), the pre-6.8 pre-arm join shapes, the 5.15 birth race, and
speed claims only on `uprobe_multi` hosts (older kernels stay correct
and finite, never fast) all still apply — see
[Known limitations in 0.6.0](#known-limitations-in-060). The v0.7.0
measurements on those kernels follow.

Guest-suite runs of the 0.7.0 development build at commit
`79108a1c7` on kernels 5.15.221, 6.1.188 and 6.6.157, with a 7.3.1
control run. The guests are virtme-ng virtual machines. No 6.9 kernel
was available in the test cache, so 6.9.12 was not run and the
fixed-filter boundary there stays unverified; 6.7, 6.8, 6.10 and 6.11
were not run either. Each item below names its measured kernel range.
The `inventory --system/--cgroup/--pid` rows below predate the scan
fallback: at `79108a1c7` `--system`/`--cgroup` refused with the live
gate while `--pid` already exited 0 with the older `live capture
refused (...)` reason; current builds fall back to scan (exit 0) on
all three with the `call counts unavailable on this host` reason.

#### 5.15 and 6.1 refuse live capture

- What the user sees: every live capture except default
  `inventory --capture auto` — `profile` (including `--mode metrics`),
  `trace`, `run`, `inventory --capture native`, counter modes and
  `--select-endpoint` — exits 1 with one line and writes no report:

  ```
  p11scope: live capture did not start: attaching p11scope's probes failed (Invalid argument); run 'p11scope doctor' for host readiness, or use 'p11scope inventory --capture scan' or 'p11scope inspect --pid N' for a scan without capture.
  ```

  Native inventory scopes prefix the command (`p11scope: inventory
  --system: live capture did not start: ...` under `--capture native`,
  same for `--cgroup`). A `run`
  workload never starts: a guarded `touch` file was never created in
  the 5.15 test run, and on 6.1 the suite recorded the same failing
  checks with no report file either (the stderr text above is the
  retained 5.15 sample).
- Kernels/conditions: 5.15.221 and 6.1.188 behaved identically at
  `79108a1c7`: all 26 live-capture checks of the guest suite refused
  this way on both (predating the scan fallback), plus the `doctor`
  unready diagnosis (exit 1).
- Why: the functional host probe cannot link uprobe-multi (`Invalid
  argument`), so admission refuses before capture, output changes or
  workload start.
- Live capture requires a 6.6+ host with usable uprobe-multi; without
  it, admission refuses and only the scan-only paths below work. The
  historical 5.15/6.1 startup
  figures in [Discovery timing](usage.md#discovery-timing-and-optional-offline-discovery)
  predate host admission; current builds refuse before any
  `capturing:` line.

#### 5.15 and 6.1 keep scan-only paths

- What the user sees: `inspect --pid N` exits 0; default
  `inventory --pid N`, `--system` and `--cgroup` exit 0 with a PARTIAL
  scan report carrying the gap `native usage feed unavailable`
  (`p11scope: native usage feed unavailable, continuing with the scan
  lane: call counts unavailable on this host: ...`);
  `doctor` exits 1 with the honest unready diagnosis
  (`Doctor: requested lane unavailable.` and `Next: use a host with
  uprobe-multi (normally Linux 6.6+) for live capture; ...`).
  [Live host capability](usage.md#live-host-capability-and-unsupported-environments)
  documents that `inventory --capture scan`, help, version, discovery
  and saved-report read/diff remain usable without live capture; that
  list was not re-measured here.
- Kernels/conditions: stderr samples captured on 5.15.221; 6.1.188
  recorded the same suite outcomes (`doctor` exit 1, same refusal
  set). No 6.1 stderr samples were retained.
- Why: these paths need no live probes; `doctor` capability-tests the
  host instead of admitting by version.
- Workaround: none needed. Gate order to be aware of: refusal shapes
  that need a running capture (FIFO `-o`, second-signal cleanup) and
  the startup-to-`capturing:` timing cannot be distinguished here —
  the live refusal fires first.

#### 6.6 runs live; one transient honest gap observed

- What the user sees: live capture works. The 30-check guest suite
  passed 23 of 24 runnable checks in the first 6.6.157 run and 24 of
  24 in the rerun (one smoke-only check plus five checks excluded for
  unrelated reasons — three cgroup checks with known product gaps and
  two 32-bit checks missing their guest prerequisite — sit outside
  the runnable set, identically on the 7.3.1 control). The `--pid`
  checks passed; which attach backend the probe selected was not
  retained in the saved reports. In one of the two runs a 25 s
  `--system` capture reported PARTIAL with exact counts and `1
  discovery step unavailable` (observation `lossy`/`skipped`); the
  rerun showed no discovery gap (observation exact, counts still
  3000; still PARTIAL for withheld attribution, same as the 7.3.1
  control).
- Kernels/conditions: 6.6.157 measured twice; 7.3.1 control clean.
  Kernel-specificity of the single transient is not established.
- Why: live capture is supported where uprobe-multi links. The
  transient left no trace beyond its own disclosed gap (the internal
  step is redacted from capture output by design), so no kernel cause
  is claimed.
- Workaround: rerun the capture if a `--system` window reports the
  `discovery step unavailable` gap with otherwise exact counts.

#### Already documented kernel-ranged items

These pre-existing entries also speak for kernels before 6.12 and are
not re-measured here: the pre-6.8 overlayfs maps-key split
(`provider's maps rendering unproven`) and the pre-6.8 pre-arm join
disclosures, the 5.15 key-operation coverage note, the 6.6 to 6.9.11
thread-exact pid filter with its automatic per-offset fallback (the
6.6.157 probe verdict was not retained in the saved reports, so the
fallback entry stands as written), and the historical 5.15
physical-identity and non-leader-exec qualifications under
[Kernels and backends](#kernels-and-backends).

### Pid-scope caller name after exec

Since v0.7.0, when a `profile --pid` or `metrics --pid` target execs
another program during the capture — proven only when the executable
file identity (device + inode of the exe) changed between the
attach-time and end-of-capture reads — the report keeps the
attach-time program in `capture.caller.exe` and discloses the
end-of-capture program in `capture.caller.exec_to_exe`, while the
stderr `target:` end note and the stdout `caller:` line name both
programs plainly. A pathname change alone is not an exec: renaming or
unlinking the running executable keeps the attach-time name with no
transition claimed. Nothing is claimed either when the end-of-capture
read cannot be tied to the target.
Residual limits: per-program call counts are not attributed (nothing
says which program made which calls); at most one transition is
provable from the two reads, so an intermediate program (A->B->C
reads as A->C) is invisible; and a re-exec of the same path is
invisible (the name is unchanged).

### Key-tracking rate ceiling

In v0.6.0, keys created during the capture that never got a
label were summarised instead of listed: re-measured 2026-11-10 on
a 5-vCPU Fedora host (kernel 7.2.9, SoftHSM 2.7.0-rc1), the published
v0.6.0, rc-5 and rc-8 all show 0 per-key rows at 6,250 calls/s for
60 s in the joint-10k-single cell. v0.7.0 lists such keys as per-key
rows labelled `unknown`: on the development host at 6,250 calls/s
for 60 s the cell shows one row with 187,499 started / 187,499
completed. Reruns on the remaining hosts are pending. On small VMs
where hook events are missed, the affected key stays unattributable
for the rest of the capture with a named gap (see [Missed hook
events leave one key unattributable](#missed-hook-events-leave-one-key-unattributable));
plain-path counts stay exact.

### Missed hook events leave one key unattributable

On small VMs the kernel can skip runs of the mapping hooks under
load. Each skip sheds the calls across it with exact counts and a
named cause. If the skipped window covers a key the observer was
proving, that key stays unattributable for the rest of the capture:
its later calls are counted in named `not attributed` reasons with
a named gap, while exact per-key rows continue for the rest. Carrying
a proved key across such a skip is future work.

### Key operations at sustained 6,000+ calls/s arrive late and can show count-only rows

Above about 6,000 key operations per second, joining calls to their
keys can lag by seconds (5-12 s seen at 7,500/s), and part of a
window can be recorded as exact named counts instead of per-call
rows: in one high-rate run about 16 s of calls showed as exact
`rejected demoted count` ranges (271,085 + 103,921 = 375,006 calls),
with the kernel ring losing nothing and every call collected and
joined. If the event ring itself overflows, the overflowed records
are counted and named as event loss; the affected calls are not
silently dropped. Sustained rates above 6,250 key operations per
second with exact per-call rows need the independent event reader,
which is planned.

### System key operations without a manifest show no per-key rows

A short `inventory --system --key-operations` capture without
`--manifest` can end before the scan seal seats and shows no per-key
rows, with a `key operations unavailable` gap naming the seal state.
Since 0.7.3 the seal seats once some provider has stayed loaded for 8
consecutive scans, and key tracking starts over only the providers
that stayed (other providers coming and going no longer restart the
wait); before 0.7.3 the whole provider set had to stay unchanged for
8 scans.
Longer captures seal and show per-key rows with no flag since
v0.7.0, and `--cgroup` captures attempt the seal since v0.7.0
(previously it never ran there). Broad inventory continues with
mechanisms and API results either way. A manifest built with the
offline helper (`p11scope-discover --module <path> -o manifest.json`)
and passed as `--manifest manifest.json` lets a short run read per-key
rows. The gap names the seal state
when the run ends first.

### Key operations can still stop recording partway through a long system-wide capture

A long `inventory --system --key-operations` capture on a busy host
can stop recording key operations partway through (measured on
v0.7.0: about 5 minutes into a 20-minute capture): later operations
never get per-key rows, the report reads PARTIAL with the stop named
as a gap, and a stderr note says coverage is partial. Since 0.7.1
the lane continues past a transient interruption at the audit step,
whether it strikes while a batch of calls is being checked or right
after (up to 32 interruptions per rolling 2 minutes, each named
as a gap with its discarded count; identical re-arms fold into one
counted row), so the stop is narrower. Since 0.7.2
the watchdog discards the staged calls of the sessions it proves stuck, or,
when it cannot tell, of every session with calls in the interrupted batch.
Those calls are counted under a named gap.
Sessions outside that batch keep staged proof and continue exact.
Other sessions in the same process can share the stuck session's loss
when it left an unresolved state-changing call. Finish trips, refusals
a re-arm cannot dispose (a permanent refusal, another step, a lane
that cannot re-sync, an unreadable clock), or a spent continuation
bound still stop tracking; the stop gap names the cause. After a
counted per-session loss, retained rows stay exact beside the line
`per-key tracking lost some calls; exact rows continue`; only a
counts-only section reads `per-key tracking stopped`. One exception
is a single call whose retained journal original can no longer be
certified at its claim step: that call is kept as a plain row
without key identity under its own counted gap (see below) and the
lane continues. The stop gap names the step where the lane stopped
and why it could not continue. Whether it stops depends on host
activity. The broad inventory keeps running to the end of the
window with exact counts and no lost calls. Workaround: rerun the
capture. The stop gap names the step and cause.

### A call caught mid-flight by a tracking interruption can lose its per-key detail

When a running batch is interrupted transiently, the discarded calls
are the staged calls of the sessions the watchdog proves stuck, or,
when it cannot tell, of every session with calls in that batch. They
are counted as `record_lost`, not kept as unknown-key rows. Calls from
sessions outside the batch keep their staged proof and seal exact once
unblocked. When tracking instead hits
a genuine break in the ingested stream, a call that was waiting
for a seal (for example behind a still-running call from the same
process) is preserved as counted history: a completed staged call
keeps a completed row without key identity, an unfinished one stays
an unfinished operation in the unknown-key bucket, and detailed
tracking continues for new work. A call whose caller took an extra
pass to resolve and was set aside just before the interruption is
also kept: its observed call is still counted and its return is
preserved as a plain row without key identity, a counted gap names
the lost per-key detail, and detailed tracking continues for other
calls. If that call's caller still had calls waiting for a seal, the
caller's feed falls back to plain rows until its next clean point.

One observed call can also lose its per-key detail without a
tracking interruption: when its retained journal original can no
longer be certified at the claim step (a replayed or duplicate row,
an original removed by an image taint, or a tainted original still
present), the call is kept the same way as a plain row with a
counted gap naming the caller. The gap names a void only when that
exact original was recorded wiped by one; otherwise its reason is
cause-neutral. Tracking continues for this process only when all of
the following hold: the call is a key use, an operation that neither
creates, destroys nor rebinds objects, or an attribute read; its own
observed return is success, a partial attribute result or an
ordinary failure (a handle or session error, a pending return or a
general or device error does not qualify); and its exact original is
still unclaimed. That original is then disposed with the call, so
the key's next seal keeps the following calls. Everything else
keeps the older fail-closed path: the original stays and the next
seal ends per-key tracking for the image with a named
`claim_unmatched` gap. This covers every other function (create,
copy, generate, generate-pair, derive, unwrap, destroy, find
including C_FindObjectsInit and C_FindObjectsFinal, set-attributes,
key encapsulation and decapsulation, C_Initialize, and the
session/login/finalize lifecycle), and also an original that is
already claimed or converted, carries a staged give-up, is reserved
for plain counting, or has a bookkeeping disagreement. If the
caller already had calls waiting for a seal, the plain
row cannot reduce in order without overtaking them: the feed falls
back first, so the capture also names a
`joint_fallback_stashed_admission` gap and the counted gap is not
its only loss. A per-caller gap that repeats for the same caller and
cause stands for that many calls: verbose text shows the count and
JSON carries `repeats`, while the concise summary counts rows, not
calls. A capture-wide void row's count stands for that many voids,
not calls. With `--max-gaps` spent, a suppressed row is counted once
in the suppressed total, not once per call.
This is rare — it requires a tracking interruption or a journal
inconsistency at the same moment a call is set aside.

Automatic continuation covers up to 32 interruptions per rolling
2 minutes; once all 32 continuations are spent the next interruption
stops detailed tracking (mechanisms and key operations) for the rest
of the run: coverage is marked `PARTIAL`, stderr prints the stop
counts, and the `semantic lane stopped` gap reports that tracking
stopped because it already continued past 32 interruptions in the
last 2 minutes. The broad inventory keeps running to the end of the
window with exact call counts, and detailed-tracking probes stay
attached until exit.

### A library that counts its users shows one key in several rows

The standard says that a second `C_Initialize` in one program is answered with
`CKR_CRYPTOKI_ALREADY_INITIALIZED`. A library may instead answer `CKR_OK` each
time and stop only after as many `C_Finalize`. p11scope then takes the second
`C_Initialize` for a new start of the library whose `C_Finalize` it did not see:

- With `--key-operations`, a key used on both sides of that call has more than
  one row, and a signature under way is shown as cancelled. The report names
  `unseen_finalize`.
- In `profile`, a session opened before that call and closed after it counts as
  an unmatched close.

The numbers of calls and errors are right. No library that is in wide use and
whose arguments p11scope reads is known to do this. The proxy of p11-kit counts
its users too, but p11scope only counts the calls into it (next section).
Workaround: none.

<a id="calls-through-the-p11-kit-proxy-can-publish-no-mechanism-names"></a>
### Calls into p11-kit's proxy and pkcs11-spy show no mechanisms or sessions of that layer

`p11-kit-proxy.so` and `pkcs11-spy.so` build their function table in memory
while the program runs. p11scope counts the calls through such a table but
does not read their arguments, because no file shows how the table is laid
out. The text report names the layer after `Calls only:`. The mechanisms and
sessions in the report are those of the provider behind it, for example
`libsofthsm2.so`, when p11scope sees that provider. They are unknown when it
does not, for example with a provider that is reached over the network.

The same holds for a provider that exports `C_GetFunctionList` and none of its
other functions, and has no PKCS#11 3.x interface: p11scope attaches to it
before the program has asked for the table, and does not change the probes
later. Give it a manifest with `--manifest`.

In 0.8.2 and before, the mechanisms and sessions of SoftHSM 2.7 could be
missing too: they were lost as soon as the program loaded another provider, as
p11-kit does with the usual Fedora setup. Fixed in 0.8.3.

`Read at first only:` names a provider whose arguments p11scope stopped reading
during the capture, for all functions or for some. The calls are still counted,
and what was read until then stays in the report. It happens when a later look
no longer proves the function table:

- another function table of the same file was found, or the program loaded the
  file a second time;
- the table was changed in memory, so that its entries are no longer the
  functions that the file exports;
- rarely, the table changed between two reads, so that one function was seen
  under the names of two. Only these functions are counted from then on. If it
  happens at the very start, they are counted only from the start, and no line
  says so.

### `trace --system` and `profile` rate ceilings on a small VM

On a 3-vCPU VM (Fedora guest, rc-8 build), `trace --system`
keeps every event up to about 10,000 calls/s with no loss; at
25,000 calls/s the observer is CPU-bound and the loss is named
(3,059,017 records lost at that rate). `profile --pid` and
`profile --cgroup` stayed exact with no loss at 10,000, 25,000,
50,000 and 100,000 calls/s; `profile --system` stayed exact with no
loss up to 50,000 calls/s (448,750 records lost at 100,000/s).

### Browser after a background caller: its first calls stay unattributed

A Chromium started after a background PKCS#11 process is already
running sheds its first calls as unrouted before the scan binds it;
the pre-existing background binding lets the finalizer prove the new
image an unbound caller, so its image taints at once
(`joint_image_refused`). When the exact image binds within a bounded
grace (3 passes), its shed-taint lifts and its birth falls back
to attach-observed above the unattributed pre-bind sheds, so per-key
tracking starts and rows populate. Images with a genuine
contradiction, images proven only by another exec of the same
process, and images that never bind within grace stay refused (fail
closed). Residual: a lifted browser child keeps its
`joint_image_refused` gap row (its first calls genuinely were not
tracked) while rows follow. Measured: the pre-fix baseline was 4 of
20 observer-first Chromium runs on a busy desktop (load 6-14) ending
`bootstrap_unavailable` with thousands of `ImageTainted` birth
refusals. The integrated-trunk proof ran 40 attempts (load 1.8-13.4):
1 errored environmentally, 20 engaged the browser and 19 never
engaged it — desktop saturation kept the observer from the browser
entirely (no bindings, births, rows, or gaps), so those cells carry
no verdict on this fix. Of the 20 engaged cells, 0 ended
`bootstrap_unavailable`, per-key rows tracked in 13, and the
shed→bind trigger fired in 10; no `ImageTainted` appeared anywhere
in all 39 valid cells. Short-lived children the scan never admits
under load stay a separate admission-coverage limitation. The same
harness measured 0 of 22 release Firefox runs (plus 0 of 5
debug-confounded runs) and 0 of 2 quiet-host Chromium runs at
baseline.

### Starting Firefox mid-capture can withhold mechanism names

On some desktops, starting Firefox while a capture is already
running triggers a one-time hook re-attach: coverage reads PARTIAL
with the `static probes detached and exact pairs reattached` and
`static probe coverage gap incomplete` skips, and mechanism names
are withheld (slots fall back to count-only). Calls are still
counted exactly. There is no workaround for the names; the counts
stay valid. A fix is planned for a later release.

### Main thread exits first: a later library load can go unreported

p11scope watches library loads per process. When a program's main
thread ends on its own (`pthread_exit`) while its other threads keep
running, p11scope can stop seeing that program's later library loads
and counts a lost load link (`task_uprobe_link_losses`). In `--system`
and `--cgroup` captures the count is withdrawn at capture end if the
whole program has exited by then and p11scope recorded no
library-load, function-list or exec event from any of its threads
after the main thread ended, because an ordinary exit looks the same.
PKCS#11 calls do not count as such an event. So a provider first loaded
in that window can go unreported, even if the threads kept calling
providers p11scope already watches; those calls are still counted.
`--pid`, `run` and selected-endpoint captures keep the count, and so
does any capture that lost or dropped discovery records. The count can still over-report in a few cases
(a thread's record racing the exit, an unknown exit order). Seeing
those later loads needs a kernel-side witness and is planned
for a later release.

### Multi attach steps stall the loop; detach can outlast the report

A 4 s Multi attach step can delay lifecycle-ring service under heavy
exec churn. Detach may finish after the report on desktops with very
many mapping processes.

### Test-only: overlay-witness flake

`witness_every_keep_reason_keeps_todays_window_when_mapped` fails
under full-suite load only (panic `prearm_witness_tests.rs:194`:
`ftrace keeps today's window`, `None` versus `Some([50..900
PreAttach])`): the fixture's post-load refresh missed the mapping.
The same binary passes in isolation and on rerun, so this is a test
fixture race, not a product regression. The fix (make the fixture
wait for the mapping observation) is planned for a later release;
a gate failure still
counts.

### System captures past 1024 processes share one deep examination per library set

A `profile`, `metrics` or `trace --system` capture, and the same in
`--cgroup` scope, on a host with more than 1024 user processes deep-scans
at most 1024 of them, one view per exact `.so`-set in rarity order;
processes with the same libraries share their representative's examination,
credited only from a complete examination with every shape member proved. The
capture stays `PARTIAL` and names what it did not examine: the
coverage line reads `discovery: N processes, M examined in detail
(limit 1024 total); same-library processes share one examination`,
and `evidence.deep_scan_selection` carries the four counts
(`processes`, `deep_scanned`, `shape_covered`, `scan_cap`).
`processes` counts user processes only — kernel threads never consume
slots and are not counted. Calls through already-mapped providers
still count (attach is process-wide); lost is per-process loader
tracking for viewless processes and any provider mapped only past
truncation (only when distinct shapes exceed 1024). The default is
1024 by the 2026-11-12 guard round: the capture raises its
`RLIMIT_NOFILE` soft limit to the hard limit at startup and holds a
fixed fd reserve so fanotify/file learning and later attaches never
hit `EMFILE`; 2048 stays behind `--max-scan-pids` pending a clean
re-measure. A larger `--max-scan-pids` value covers more; the coverage line
and `evidence.deep_scan_selection` name what was not examined.

### Diagnostics on stderr can be lost silently in three cases

In v0.7.0, diagnostics on stderr can be lost silently in three
cases. Capture data and the report file are not affected in any of
these cases, and fixes are planned:

- p11scope runs as a different user than the owner of the terminal or
  pipe it writes to (for example `su bob -c 'p11scope ...'` on alice's
  terminal, or `sudo -u bob p11scope ... | tee`) without permission to
  reopen it: messages, including the final error line, are not shown;
  the exit code still reports failure. Running as root or with the
  setcap capabilities on your own terminal is not affected.
- An extremely low open-files limit (about 4) with stdout redirected
  and stderr a pipe: messages are not shown either.
- A very slow stderr reader (for example a slow SSH terminal or
  `2>&1 | tee` under load): some diagnostic lines may be dropped, and
  the number dropped is not reported yet.

### A mid-load plan rebuild can lose first calls in its replace window

When a new worker's view arrives while the attach plan is still
loading, the rebuilt plan replaces every probe (detach, then
reattach; 33–59 ms measured in the run-tree cells). Calls that enter
in that window are lost, and the loss is not disclosed: the report
carries no gap row for the interval, only the replace evidence (a
second counter-slot row for the endpoint, or a failed replacement's
null attach). The run-tree learned-provider cells judge exact
per-call accounting, so a rebuild that lands in a call burst fails
them intermittently (seen on 6.6, 6.12 and 7.3 CI legs); the CI gate
records the witnessed
shape as the reviewed `PLAN-REPLACE-GAP` expected failure (a miss the
report ties to a replace, within the calls before the last re-attach)
on the two affected cells, while overcounts, unwitnessed misses and
any other failure stay failed. Timing the interval and disclosing the
window is planned (the `PLAN-REPLACE-GAP` fix lane). Rerunning the
capture usually lands a clean run.

<a name="run-with-many-short-lived-children-can-rarely-miss-seconds-of-calls"></a>
### `run` with many short-lived children (fixed in 0.7.2)

Fixed in 0.7.2: `run` captures no longer drop attached providers when
processes turn over; the turnover shape did not occur in 100 runs on 6.6
and 20 of 20 on 6.12 and 7.4-rc2 (7.3.1 was not re-run), and loss in that
turnover case is disclosed with a gap row. Other loss shapes keep their own entries: a
mid-load plan rebuild still loses first calls in its replace window without
disclosure (see above), and KI-21, KI-22 and KI-36 name further uncounted
shapes. Before 0.7.2, on several kernels, a `p11scope run` capture with
many short-lived child processes could rarely miss a few seconds of calls
without recording a gap row for the interval.

### Stub-pool provider manifests cover one getter-call order

Since 0.7.1 the offline helper mints the interface enumeration before
the legacy table, so the manifest records the first-mint v3 slots
(68/69, `C_GetInterfaceList`/`C_GetInterface`) that a workload's first
v3 getter call uses. That is the observed order: every p11-kit matrix
leg calls a v3 getter first. The trade-off is the reverse order: a
workload that calls `C_GetFunctionList` first and a v3 getter second
spends its first pool mint on the 68-slot table, so its second-table
v3-only calls land on stubs the manifest never recorded and stay
unattached. Static providers return the same tables whatever the
order, so their manifests are unchanged.

## Known limitations in 0.6.0

The following limits apply to the v0.6.0 release. Rate, latency and
start-up figures below were measured on the pre-freeze integration
lane; the [Qualification record](../CHANGELOG.md#qualification-of-this-release-2)
names the source SHA behind each check the release rounds re-measured.

- Key operations sustain 6,250 calls/s for 60 s with exact per-key rows
  and no capture loss in every measured run at that rate; plain call
  counts stay exact at 10,000 calls/s for 60 s without
  `--key-operations`. With key operations on, a lossy run's call
  counts can fall short; every lost record is counted and named
  (one call writes up to two records). Above 6,250 calls/s (measured
  with the earlier 16 MiB ring; the 32 MiB ring since v0.7.0 has not
  been re-measured and can only overflow later) the event ring can
  overflow between reads and key-operation tracking ends with a named
  gap. 10,000 calls/s with key operations
  is not yet sustained. Re-measured 2026-11-10 on the reference host,
  v0.6.0, rc-5 and rc-8 all show 0 per-key rows at 6,250 calls/s for
  60 s; the cause (keys created during the capture that never got a
  label were summarised instead of listed) is fixed in v0.7.0, which
  lists them; see [Key-tracking rate ceiling](#key-tracking-rate-ceiling).
- Key-operation rows lag their calls: p99 from call return to visible
  row is about 1.6-1.9 s in quiet runs (1,624 ms and 1,895 ms in two
  qualified 60 s runs), against the 1.5 s target; under host load it
  rises toward about 4 s.
- Key-operation tracking may not start at all in about 1 in 4 runs (3
  of 12 measured cells, at every call rate): no birth is offered for
  the tracked process, reported as `joint_birth_unoffered` with "Joint
  birth unavailable; retained S1". Plain call counts stay exact in
  those runs; re-running the capture is the workaround. Re-measured
  2026-11-12 on the v0.7.0 pre-release candidate c94555552 (Fedora
  7.2.9, SoftHSM HMAC workload): tracking started in all 40 short
  cells (20 `--pid` and 20 `--system`, half at 1,000 calls/s and half
  at 6,250 calls/s, 4 s each), with exact per-key rows every run and
  no `joint_birth_unoffered` gap; the v0.6.0 miss shape was not seen.
  Those cells ran one workload at a time; concurrent foreign SoftHSM
  callers were out of scope for this re-measurement.
- On busy hosts the kernel can skip re-entrant runs of the mapping
  hooks; each skip raises a new fault era. Calls across the skip are
  shed with exact counts and a named cause, affected instance rows read
  `uncertain`, and key operations the observer cannot attribute with
  certainty are counted in named `not attributed` reasons while exact
  rows continue for the rest.
- A call from an untracked process that is still in progress when key
  operations are sealed cannot be accounted for, so it is counted in
  named `not attributed` reasons instead of waiting for the run
  deadline. Exact per-key rows continue for operations the observer can
  attribute with certainty, and the plain per-call counts are
  unaffected.
- The memory of refused processes holds 16,448 entries. Past that,
  every new untracked caller keeps the plain per-call view with the
  same `joint_image_refused` reason; processes refused earlier stay
  refused and tracked callers are unaffected. At one new foreign
  client every 3 seconds that is about 14 hours of capture.
- The ledger that settles transient admission-deferral scan refusals
  when an endpoint is later admitted likewise holds 16,448
  endpoints; entries for admitted tasks are forgotten as their tasks
  retire, while entries for tasks that never admitted stay until the
  cap. Past the cap (or for a caller whose process start time could
  not be read, so its generation is unprovable), deferral refusals
  stay counted and named per reason in `refused_endpoints` even if
  the endpoint later admits with complete data: the run over-reports
  refused endpoints rather than risk hiding one. A run that hit the
  cap says so on its stop scan-refusal gap ("N not settled: ledger
  full").
- About 0.5% of `run` captures on overloaded hosts miss startup
  entirely: the kernel delivers neither loader nor lifecycle records
  for the whole run, so the child runs unwatched. Those runs report
  PARTIAL (incomplete) with the named cause "loader BPF delivery
  failure suspected"; no run reports a wrong count. No miss was seen on
  low-load hosts (0/120 on Fedora).
- A child process can use a provider before it is watched: calls made
  before the watch starts are missed, and the affected watch reads
  `unknown` with reason `use_before_admission`; the JSON also carries a
  `before_semantic_boundary` gap ("physical provider use preceded first
  observed semantic registration") and the late provider's unwatched
  window. Affected runs read PARTIAL. Workaround: none; the missed
  calls stay named in the unwatched window.
- `run` captures the command with its child processes: the child is
  placed in a dedicated cgroup under the observer's own cgroup before
  release, so fork/exec children, `sh -c` and `env` wrappers and
  double forks are born in the cgroup. The pause chain holds the
  direct child; descendants stop only briefly at their first map of
  each new executable file (see the run first-map stop above);
  `--pause never` stops neither. Killing the observer with SIGKILL while
  the child is held stopped writes no final report (no handler can
  run); the child resumes when the observer dies, through its SIGCONT
  parent-death signal, and stopped descendants through the run's
  watchdog. A pause stop a probe queued in the instant the observer
  dies is not ruled out; check the child with `ps` after such a kill.
  While an arm-failure disarm stays unproven, every disabled pass
  sends a protective SIGCONT for any stop that may have landed on the
  doubted key; that signal also resumes a stop the operator meant
  (job control), until the removal proves the kernel clean (a
  repeatedly failing release ends the capture instead).
  A descendant that loads an
  already-attached provider file is observed from its first call.
  Without the first-map stop a short-lived descendant that cold-loads
  the provider can retire before admission: its calls are then
  missing and the run reports `PARTIAL` with `pid_descendant_gaps`. Pass `--prearm-module` for
  the provider so cold grandchildren are hooked from their first
  call. (`sudo`/`setuid` inside the command cannot elevate under the
  child's `no_new_privs` hardening, so privilege hops are not a
  supported shape.) Descendants that retire between admission passes
  count `pid_descendant_gaps` like cgroup scope (same lossy-by-design
  rule: exact counts with `PARTIAL` observation when providers are
  prearmed or already attached; unprearmed cold grandchildren may show
  missing calls), and descendants still alive at run end are handed
  back alive, disclosed by count (`run_tree_handed_back` with a `run
  process tree` gap). The run still ends with the direct child's exit.
  Without permission to create the cgroup, `run` degrades to its exact
  child with a named gap. `profile --pid` still observes exactly the named process, never
  its descendants: a fork/exec child, `subprocess` worker, or
  `multiprocessing` spawn child that loads a provider gets no probes
  and its calls are entirely absent, however long it lives. This is the
  exact-PID scope (discovery sweeps only the named PID and probes bind
  to that process alone), not a timing race. Exact `--pid` scope observes
  only the named process, never descendants. `inventory --system` and
  cgroup scope include short-lived processes; owned `run` scope includes
  the started command's tree.
- Chromium as an owned `run` child needs a short `TMPDIR`. Chromium
  itself aborts (SIGABRT, exit 134) when its
  `$TMPDIR/org.chromium.Chromium.XXXXXX/SingletonSocket` path exceeds
  the 107-byte Unix socket limit, with or without p11scope, so a deep
  `TMPDIR` makes every launch fail. With a short `TMPDIR`, a
  2026-11-09 check (Fedora, kernel 7.2.9, headless Chromium 1248 on
  `about:blank`, no `--module`) completed 4 of 4 runs under the default
  `--pause auto` and 4 of 4 under `--pause never`. The `auto` runs
  report `pause: partial`: one of their six pause cycles ends at its
  deadline while the engine is still applying the attach batch
  (`pause_diag=deadline_during_engine_apply`), so that cycle's load is
  not protected. Flows with a registered provider were not rechecked;
  the browser cells capture Chromium attach-driven.
- Container providers carry named unproven cases: the container checks
  use one kind node, and multi-node clusters, CRI-O and the cgroupfs
  driver are not exercised. Docker shared image layers and copy-up, the
  kind DaemonSet, attach into a pod, a pre-attached provider in a new
  pod, a Knative pod scaled from zero, and a node-wide late provider (a
  reported boundary) were the exercised shapes in the v0.5.0 campaign;
  the 0.6.0 re-proof is a candidate gate. A process that loaded a
  provider before a copy-up keeps its counts when p11scope already
  watched the file. When p11scope starts after the copy-up, it may read
  `unknown` with the `original_file_unproven` gap and its later calls
  are missed; restart such processes.
- The overlay-identity witness proves up to 8 refused callers per
  deep scan and per kernel-route sweep pass, and up to 1024
  refused callers per no-route sweep pass (single-shot
  inspect/inventory sweeps prove through the same witness under the
  1024 budget): past each route's budget, callers take turns across
  passes while the rest keep the named loss (`original_file_unproven`
  for deep scans, `overlay_kernel_unavailable` for sweeps). While a
  caller waits for its turn, its edge reads uncertain and its in-flight
  operations end as unknown.
- Strict speed claims apply only on kernels with working uprobe_multi,
  normally 6.6 and newer: the rate and latency numbers above were
  measured there. Older kernels stay correct with a finite stop but are
  not speed-qualified; there `inventory --capture auto` falls back to the
  scan lane (exit 0 with modules and callers, counts unknown under the
  `native usage feed unavailable` gap), while `profile`, `trace`, `run`
  and `inventory --capture native` refuse with a `live capture ...`
  refusal (`unavailable` or `did not start`). A short `--cgroup` fallback
  there publishes its completed first pass like `--pid`/`--system`
  (modules and callers shown, counts unknown); only a run whose
  deadline already passed before the first collection starts still
  reports the empty view with the `no complete collection pass` gap.
- Per-key rows cover operations that start after the attach.
  Attaching to an already-running process (for example a running
  Firefox or Chromium) works: operations that start after the attach
  get rows, earlier operations are counted in named gaps, and a key
  first seen before the attach reads `type unknown (not established
  while observed)`, never dropped. Starting the observer first
  (`--system`, or
  a cgroup scope) and then launching the application also works; no
  restart is needed either way. Call counts, mechanisms and the rest
  of the inventory still work in every case.
- Inventory accepts `--max-endpoints` from 1 through 131072, with a
  32768 default, so a host with several p11-kit copies (about 20K
  endpoints) is covered by `inventory --system` with no flag. This is
  a finite, capture-lifetime physical endpoint budget; unloading does
  not refund IDs. The values are measured on uprobe_multi hosts (the
  only hosts where live capture runs): the endpoint maps cost 8 bytes
  per endpoint of payload, attach costs about 256 bytes of kernel
  memory per attached endpoint, and per-hit cost does not grow with
  the endpoint count. Detailed per-call capture keeps its separate
  2,112-slot budget (512 with `--no-default-features`) and counter modes keep
  their 8192 planner ceiling, because their per-CPU maps scale with
  slot count times CPU count and are not equally cheap to raise.
  Caller-pair, discovery-owner and work limits stay separate, and
  selecting a larger endpoint budget does not increase them.
- Counts seen through the p11-kit proxy can include the backend's
  own internal calls, and can miss calls made before the observer
  attached. Direct providers are exact. For exact counts, point the
  capture at the backend provider directly.
- The key-operations section reason can latch `authority_lost`,
  rendered "per-key tracking stopped", after a watchdog trip or
  disposed staged history, even while exact per-key rows continue
  beside counted loss. The latch names the loss, not a stopped view:
  read the rows and the `not attributed` counts.
- `inventory --pid` leaves a one-shot caller's use unattributed: a
  caller that uses a provider and exits between two passes shows no
  edge entries while its calls fold to the module as unattributed
  use. `profile --pid` binds the same flow per caller (full entry below).

Under a saturating multi-threaded flood (twelve threads spinning PKCS#11
calls for 5 s, about 190,000 calls/s), the userspace drain can lose ring
events on small hosts: on a quiet 3-vCPU host the twelve-thread
flood lost 356,859 of ~976k events, disclosed as `event_loss` with
PARTIAL coverage, while the same-volume six-thread flood completed
947k calls with zero loss (live-triage measurements). vng guests
(6.6/6.12/6.18/7.0/7.3.1) hold the twelve-thread flood
in the same runs, except one v6.12 guest `mt-exact` failure observed in
the same campaign — loss-free at twelve threads is typical off the
small host, not guaranteed. For exact captures under a synthetic flood,
size the workload to about two producer threads per CPU; no
real-application rate is claimed.

Measurement modes aggregate on eligible LP64 hosts, subject to independent
feature/load limits. A refused counter-mode or Detailed start exits nonzero
without writing a report or starting the requested `run` program. Latency
banks grow with
the host possible-CPU count and refuse with `counter-memory-limit`
past the per-capture kernel-map memory cap on hosts with many CPUs.
Each CPU has its own 65,536-entry return-value pool, and
saturation is reported in the collection health. A lost call
start, a lost return, or a lost RV insert counts per call under its named
cause while counter reads stay fresh; a lost start after the call has
entered (a refused START insert) or a lost return leaves that call
showing as in flight on its endpoint, while a lost RV insert still
completes the call. A call lost in the attach-to-commit staging window,
before it entered, never appears on its endpoint: it is counted in the
start-loss evidence with no in-flight row. One bank's unreadable cell
gaps only its slots with a `bank_gaps` count, and a health or kernel read
failure degrades the evidence with a named flag. A gap read publishes the
last good values (stale) until the next exact read telescopes, except the
first read of a generation, which publishes its current rows with zeros as
unknown for the failed slots; either way the report reads PARTIAL.
A legacy aggregate read
that cannot read one slot's counters reports zero for that slot as unknown
with a `legacy_collection` gap, and one unread kernel-evidence cell reads 0
as unknown with its name; the rest stays exact and the report reads PARTIAL.
This holds for the last record of a `trace` and for the report of a `run`
whose startup failed too, and the coverage line names what was not read. A
counter map that cannot be read at all is named in `snapshot_failure`.
Per-call
profile/trace capture stays fixed at 512 attach slots (2,112 only in
the WIDE source build). A recognized forwarding layer (such as
p11-kit's proxy closure array, about 6,530 endpoints per copy) is
decided after all providers in every scope and admitted by what it
publishes: only tables with publication evidence (a live
`C_GetFunctionList` / `C_GetInterface(List)` return, interface linkage,
a manifest, or export agreement) attach, taking no heuristic slots, so
the layer can never crowd out a real provider. Calls made to its
functions without hooks are not counted; each attached provider counts
the calls it receives. A total is the sum over all providers, so a call
passed on from one provider to another counts at each; p11scope does not
yet record who made a call. When nothing is published
yet, a named gap says so and the capture continues. An operator-named
layer (`--module
<path>`) is the sole exception: it keeps a reserve-capped
leading-templates prefix, because a remote client's tables are handed
out before any export probe can observe the return (costs of covering
the layer are measured in
`docs/notes/2026-11-01-p11kit-proxy-layer-measurement.md`). Under
inventory, counter and broad admission a closure array that does not
fit whole is refused whole with its demand stated.
An ordinary provider that does not fit whole in a shared-scope Detailed
capture is admitted on the leading-tables prefix that fits,
with a named `provider_prefix` partial gap stating attached versus
needed endpoints; it is refused whole only when not even its strongest
table fits within its reserve-aware budget, or when its corroborated
(published) tables together do not fit — published tables stay atomic,
since spilling one as uncorroborated would mislabel corroborated
evidence. Inventory admits whole within its endpoint budget (32,768 by
default on `inventory --system` with uprobe_multi, up to 131,072 with
`--max-endpoints`), and counter and broad admission keep their
complete-union whole rule.

Endpoint selection (`--select-endpoint` with `--mode metrics` and
`--counter-mode`) details one function from the broad counter's own
cells between a selection-time read and the close read. It resolves
on `--pid` and owned-`run` captures only; `--cgroup` and `--system`
refuse by name. The name resolves once at start; a provider loaded
after start needs `--prearm-module <provider.so>` (with `run`, usually
required). If the watched process replaces itself (exec) between
the two reads, the slot retires, the close boundary cannot be proven
clean, or discovery ring loss or truncation grow
inside the window, the detail is withheld with a named reason while
aggregate counts continue. A leader exit that is the last lifecycle
record ends the window cleanly, also for a `run` child whose own start
was recorded before the window opened, and the detail renders the calls made
before the exit. Loader scans left unfinished by the exit itself, and
loader rejects the exiting process explains, are counted apart as
exit-only and do not void the detail; other truncation still counts,
including loader rejects the observer cannot tie to the exit. Those
withhold the detail as `broad_stopping`, so an owned `run`
child that loads and exits at once may still void intermittently (about
1 in 10 runs in local testing). A child that keeps running for a
few seconds after its provider loads is unaffected (measured with a
3-second gap). Each bracketing read samples the return-value table
before the slot counters, so a call that completes between the two
passes leaves a torn window. The close read is taken once more when it
comes out torn; a window still torn is withheld as
`broad_plan_topology`; against a busy `--pid` target this can withhold
most windows. A call that completes inside the selection-time read
itself tears the same way: an owned `run` child that calls as soon as
it starts can leave its own startup calls there. A `run` child that
waits for the `p11scope: capturing: ` line before calling keeps its
later calls inside the window, but that covers the opening boundary
only: a child still calling when a `--duration` window closes can
tear the close read (as above). With `--pause never`, the observer
attaches a provider's export hooks shortly after the child loads it
(return hook first, then entry hook). A `C_GetFunctionList` or
`C_GetInterface` call that runs between those two attaches counts one
discovery state failure (`discovery_state_failures`). The report carries
it, and it does not withhold the detail: the counts of the selected
function do not depend on it. When such a failure leaves the kernel state
damaged, all hooks stop (`kernel_control.capture_halted`), and the detail
is withheld. The default pause policy holds the child at
its provider load until those hooks are live.
With `run`, a host whose kernel and userspace monotonic clocks cannot
be compared (a time namespace offset, or a kernel without the time
namespace files) refuses the selection as `promotion_scope_unsupported`.

A capture follows at most 256 provider loads and tracks at most
262,144 program images; past either limit the report carries a named
gap and reads PARTIAL (full entries below). Stopping a very large
capture can refuse its fixed 384 MiB graph pool: the stop ends as a
finite incomplete stop, with retired objects still reported attached
and the measured peak disclosed (full entry below).

A timed run shorter than the first full pass (5–10 s on a busy
host) still publishes that first collection on every scope: pass 0
runs to completion past the deadline, then the run ends. Modules
and callers are shown; on a live lane counts read `not attached`
with a `stopped before attach` scope gap, since no attach starts
after the stop. Only a run whose deadline already passed before
the first collection starts reports 0 callers with the `no complete
collection pass` gap and one informational stderr line. An operator
stop during a `--cgroup` pass-0 collection still cancels it
promptly, so Ctrl-C stays responsive: that run publishes the
callers scanned so far with the `collection incomplete (stopped by
operator)` gap (scan-only, counts not attached, no completeness
claimed), while `--pid`/`--system` finish the in-flight collection
and keep it scan-only. Overrun past a deadline is bounded by one
full bounded pass (shared per-pass work allowance: 16M units on
Detailed passes, 1M units on inventory passes; cgroup walk limits: 4096
directories, 65536 members, 8 MiB total, 70 FDs; at most 128 pinned
processes; deep-scan cap default 32; no wall-clock cap; a hung
filesystem call still blocks like before). The first
calls a provider makes after a late load can be missed before its
probes land, and use before admission voids that watch (`unknown`,
`use_before_admission`). Very short-lived callers can stay unbound or
unattributed (see below); the `--track-short-lived` opt-in mode
classifies their gaps into static-linkage hints and exit-time mapping
verdicts instead of leaving bare counts, but full call attribution
for them is still planned.
Short-lived processes missed at system scale are counted only as gaps
(`pid_descendant_gaps`); their calls through attached providers still
count. A process whose main thread had already exited when the capture
first met it is not admitted, and its calls are not counted; with `--cgroup`
it is admitted when exactly one other thread goes on. `inventory` counts
the same programs in its row `programs not read`. With `--capture scan` it
gets no event when a program ends, so it names only the programs that still
ran at the end.
Every process admitted after the initial membership sweep — a fork child,
an ambient fork, any newcomer — and every leader exit that matches no
admitted generation counts `pid_descendant_gaps` and keeps the observation
lossy, even when the owned counts prove exact. The gap is a true
disclosure, not an over-broad one: between the process's birth and the
observer's admission (and loader arming), it could have mapped, used, and
unmapped a provider the observer never attached, leaving no trace the
later scan could find. A capture whose scope forks, or a `--system`
capture on a machine with any process churn, is therefore inherently
`PARTIAL` on this axis; the PARTIAL names the unadmitted scope.
`run` is the exception, as long as it can stop programs: a forked child
uses what `run` already hooked, and what it loads or starts is stopped
until it is hooked, so it counts no such gap. Its calls are still missing
when it alone asked a library for its functions and the library made that
list while it ran. The report then says so (`function list not fully
identified`): p11scope compares the counted calls of each getter with the
lists that it saw, the calls of `C_GetInterfaceList` that asked only for the
size, and the calls that the library refused. The report can say that calls
may be missing although none is: when a forked child asks only for the size,
or when `C_GetInterfaceList` succeeds with an empty list, which p11scope does
not report. In one narrow case it can still say exact although calls are
missing: a call that began just before p11scope started to count it and
returned after can stand for one later list that was not seen. A library that
p11scope knows only from its file, because it could look at no program
that has it, is not judged this way. Loader
hits are different: a load whose record resolves benignly — accepted,
scan complete, no new provider, no suspicious close — is counted in
`loader_discovery.benign_hits` and no longer gates exactness. What still
gates it is an unaccounted hit: a new provider (a true late window), a
close nobody's mapping explains, an incomplete scan, or a lost record.

If a process exits while loader inspection is still pending, the report may
include a `discovery_truncated` gap. Unread metadata remains unavailable;
call coverage is evaluated separately.
A post-exec instance whose semantics cannot be proven appears as a
named gap (`gap [instance semantics refused] instance_unproven`), not
a joined instance. If a multi-threaded program unloads and reloads a
provider at the same address between two scans, the capture shows one
instance; per-caller call totals are unaffected. Finalizing and
re-initializing inside one load (a `C_Finalize`/`C_Initialize` cycle)
is also one instance.

v0.6.0 reports key operations when opted in with `inventory
--key-operations` and rows populate: the `key operations:` line then
counts completions per operation category, and the JSON report carries
the rows under `object_observations`. Without the opt-in the line reads
`not recorded; add --key-operations`. With `--key-operations` but a refused subset, the
line names the rerun or check remedy; when the journal start itself is
refused, it names the request and the cause (`requested, but per-key
tracking did not start (<cause>)`). A linked capture whose tracking
never starts reads `not available — per-key tracking never started, so
no key can be named yet`; retained folded rows instead read partial
with the rows beside a coverage note. Mechanisms and API results are
reported as before. An ordinary native-retirement refusal during a `--manifest`
capture ends the first stop with an incomplete report and a nonzero
exit. Uncertain native ownership stays retained and replacement
admission stays blocked; the refusal is not proof of clean detach.

In v0.6.0 release builds, key operations use the per-key-tracking opt-in
`p11scope inventory --key-operations` (default off),
with the following birth-marker limits. If any watched call of a program is
not fully captured — the call ran outside the selected scope, its binary
interface was refused, or the call was dropped (a lost identity, start record
or ring slot, or a thread killed in the middle of the call) — the operations
the observer cannot attribute with certainty are counted in named `not
attributed` reasons, and rows resume at the next clean point. The program's
call counts and per-function summaries continue throughout. For scope
misses, widen the scope (`--cgroup` or `--system`); otherwise re-run the
capture.

Each recording can newly cover only a fixed number of programs (about 16.8
million). Once that budget is spent, programs already in the report keep their
key-operation rows, but programs started afterwards get none. Call counts
continue for all programs. This happens only in very long captures or under
extreme program-start churn; ordinary runs never reach the budget. Split the
capture into shorter runs to stay under it.

On 5.15 kernels, a program that starts while the kernel is momentarily busy
recording it can miss coverage entirely: its later calls are counted but never
joined to key-operation rows. This loses coverage for that program only; it
never produces a wrong row. A second capture starts the program cleanly.

Under `--pid`, only the named process contributes key operations; it stays
covered when it replaces itself with a new program in place (an exec keeps the
same process). Programs it starts while the capture runs (children) are not
observed, even when they call the same provider. One narrow exception, with
`--attach-backend singles` only: a child started with vfork (as with
posix_spawn) that still shares the target's memory and calls the provider before
starting its own program is marked as not covered. With `multi` the kernel drops
such a call before p11scope sees it, so the child is simply not observed.
(`auto` can pick either.) Neither case is verified live yet.

At very high call rates the kernel's event ring of a native inventory capture
can fill before p11scope reads it. The kernel then refuses new records but
counts them, and p11scope reports every refusal: the report carries a
`native capture events lost` gap, the stop line carries a separate `lost`
count, and `observation.semantic_capture.events_lost` holds the same total.
These records are counted only there, never in `unrouted_returns` or in the
stop line's shed count. If p11scope cannot read the kernel's counter, the
report carries a `native capture events loss unknown` gap instead, and
`events_lost` is never lower once the counter has been read; until a later
read succeeds it may undercount the real loss (the kernel's counter is
cumulative, so that read restores the exact total). Two
limits apply. Prompt draining of a full ring applies only when the capture has
fallen back to its older path (after a `joint machine unavailable` gap), so it
does not raise the call rate an ordinary capture keeps up with. The counter
also counts records, not calls: under `--cgroup` or `--system`, a refused
process-start (fork) record counts as one lost call, so the reported loss can
be higher than the number of calls actually lost, never lower.

A `semantic admission deferred` gap (reason
`semantic_unavailable:no_receipt`) is a note, not a loss. It means a
discovery pass could not yet scan a caller (usually one that has made no
provider call the kernel has seen yet), so key-operation tracking for that
caller starts at a later pass. Calls the caller makes in the meantime wait for that pass and are
counted. If the caller is never admitted (for example, it exits first), each
call it made is shed and reported under the separate
`semantic calls unrouted` loss gap. Waiting calls also share one
capture-wide queue of 1,024 calls: past it, later calls are shed even
while their caller is still waiting to be admitted, and are reported in
the same gap (`pending_capacity=N`). Every other
`semantic admission refused` reason still marks a loss.

Under `--key-operations`, such a shed call, or one refused later
(`semantic input refused`), ends key-operation tracking only where it can leave
a hole in a key history. When the process that made it has a key history (also
one from before its last exec), the histories of that process end
(`joint_seal_h3_loss_history_loss`), its next calls begin new ones, and those
of the others go on. When nobody can say whose history has the hole, because
the call carries no process identity, its batch was dropped as a whole, or a
known process has just started another program that is not tracked yet, the
histories of every process end. A call of a process that is known but has no
key history yet is reported under
`semantic calls unrouted` and ends nobody's tracking. Neither does a call whose
kernel-assigned process identity differs from every caller being tracked: it is
reported under the lane-wide `semantic calls unrouted from other callers` gap
(repeated drains sum into one counted row per bindings count). Both still count
in the stop line's shed count. Calls shed before any caller is tracked are
reported at once in the `semantic calls unrouted` gap (`with 0 bindings`),
and their effect is held (up to 1,024 distinct processes) until the first
caller is tracked. If every one of them came from another process, a
`pre-binding unrouted calls resolved to other callers` note says so and
tracking continues; one from the tracked caller itself, one without an
identity, a full hold, or a stop before any caller is tracked still counts
as the loss that ends tracking. A known process that lost calls
this way may enter key-operation tracking with its next calls. Two cases keep
it out longer. When one of its calls was counted before its key history could
begin, for example in the same moment as the loss, it keeps the plain per-call
view until the histories of all processes start again, which may be never in
that run (`joint_birth_after_calls`). When a call that creates, changes or
removes keys or sessions was still running at the loss, its end keeps the
process out for 16 discovery passes; calls counted in that time then have the
effect just described. A process whose calls were reported as another caller's
may still enter when it is identified within three discovery passes. Later it
stays out until all histories start again: it keeps the plain per-call view and
a `Joint birth unavailable; retained S1` gap names `joint_image_refused`.

A call that is still in progress does not hold up the tracking of other
processes, however long it runs. Its own process gets no key rows for what it
does while that call runs, and none for the rest of the run when the slow call
is its first one: only the plain per-call view shows it. Only a call without a process identity that is
still in progress when key operations are sealed cannot be accounted for;
tracking then trips after about 6 s with a `joint audit made no progress` gap
naming the stuck frame instead of waiting for the run deadline. The
lane re-arms and discards the tracked sessions held behind that call,
counted. A stall that never clears keeps re-arming about every 6 s; it
does not stop the lane on its own. It never hangs, and the plain
per-call counts are unaffected.

The calls that have no key-operation row are also listed by process, with
their number and the reason. `calls without a proven provider load` lists the
calls of `semantic calls unrouted` again, for every process that is known: the
latter is the total, so do not add the two. `calls missing from the key
operations` has the other calls that reached no row: the load could not be
confirmed in time, the record did not fit its process and provider, the
function could not be matched to a key operation, or more came at once than
one step takes. Those of a process that is not known share one row without a
process. When a recording had to be given up at its end, or when more calls
were waiting at the stop than are read in order, one row says `N calls were
read but could not be told when the recording ended`; their processes are not
known any more. If the last records could not be read, one more row says that
more calls may be missing, without a number. Version 0.8.2 and older did not
tell of these calls. Up to 64 processes are named for each reason; the calls
of the others are in one more row. The plain usage counts are not affected.
The key-operation rows do not say when their recording began, so calls made
before it are not named there.

The memory of refused processes holds 16,448 entries. Past that, every
new untracked caller keeps the plain per-call view with the same
`joint_image_refused` reason; processes refused earlier stay refused and
tracked callers are unaffected. At one new foreign client every 3 seconds
that is about 14 hours of capture.

When callers with provider edges exit before semantic admission
completes — the common shape for suites that spawn one short-lived
process per test — the terminal `callers never admitted` gap counts
them. Callers whose instance registrations were refused for cause
(identity, capacity, ...) count separately under the terminal
`callers refused admission` gap, never as exited before admission.
Callers admitted after their calls were already collected shed
those calls the same way; the terminal `admitted callers with no
joined calls` gap counts them. Their unjoined calls shed instead of
joining (counted under `semantic calls unrouted` and the
key-operations `not attributed` tallies), so no per-key rows can name
them even though discovery saw their provider mappings. This is a
design boundary, not a missed observation: a collected capture fixes
each batch's binding set when the batch is collected, so calls from a
caller the observer has not admitted yet cannot wait for a later
pass. Longer-lived callers row normally once admitted. What
matters is when the calls happen, not just how long the process
lives: a process whose only call runs milliseconds after exec sheds
it even if it then sleeps for seconds, while sustained calling after
admission rows.

Processes that exit before any scan examines them (tens to hundreds
of milliseconds on a loaded host) never gain caller records at all:
they are counted and named by process number in the row `programs not
read` together with other programs of the machine, not in the per-caller
gaps above. Per-caller attribution below the discovery floor needs
exit-time identity the observer does not retain by default.

Identity checks through the userspace backend need extra per-file checks on
btrfs to identify mapped providers correctly. This affects
`inventory --system --identity-backend userspace` and the userspace fallback
when kernel identity is unavailable. A Fedora Linux 7.2.9 comparison of GNU
builds using Rust 1.99.1, 400 processes and 8 mock providers on btrfs completed 10
matched rounds with equal coverage. Against the earlier identity implementation,
confirm-stage p95 rose from 66.600 to 84.055 ms (+26.21%); whole-pass p95 rose from
255.444 to 288.012 ms (+12.75%). Those figures are the 2026-10-27 campaign
(POST `b58ef1b5ec41bcb793b8741c3fc5ba62ae849d8e`, PRE R-14 `96624556`;
H4A FAIL with coverage ok; paired-median total +6.50%, bootstrap 95%
upper +8.10% within its 10% bar, wall ok; internal qualification
record). A second 2026-10-31 campaign at
POST `ba92b4e2c29fc4db97b870ec1f0b28d4acabebef` (same PRE, same
400-process/8-provider Btrfs shape, 40/40 runs) is also H4A FAIL with
coverage ok: confirm-stage p95 168.529 to 178.216 ms (+5.75%),
whole-pass p95 612.2 to 850.9 ms (+39.00%; absolutes derived in the
analysis, the gate prints only the percentage), paired-median total
+37.83%, CI95 upper +43.53%, wall ok (internal qualification record
and analysis).
Absolute times are not comparable across campaigns, only
within-campaign ratios are. These are measured costs for that workload, not
bounds for every host. The default `--identity-backend auto` uses kernel
identity where available. Further userspace speed work is unscheduled: the
measured cost stands as disclosed until feasibility measurements identify
removable work.

On some overlayfs setups before Linux 6.8, p11scope may be unable to
prove how a provider file appears in /proc maps: the opened file and
its mappings legitimately carry different keys there, and the kernel
check that reconciles them can come back inconclusive. The provider
pin then carries the note `provider's maps rendering unproven;
callers mapping it may stay unbound`, and callers mapping that provider
may stay unbound. This key split does not happen on Linux 6.8 and later.

On kernels before 6.8, a live 6.6 capture whose scan and pre-arm halves
join across the live id change keeps `unobserved_windows` as
`[late_discovery, mapped_unattached]`: the exactness proof maps are keyed
by object id and cannot span the fd-to-scan id change, so the windows
stay disclosed rather than reading `[]`. This is a fail-closed
disclosure; the structural merge, evidence union and exact observation
hold.

File identity on some filesystems has known edge cases, found by a
dedicated test study on 2026-11-03 (Linux 7.0). Since 0.7.0 the inspection
cache key and the pin-merge joins carry the held file's own device, so two
Btrfs subvolume files (39 of 40 back-to-back pairs matched on maps device,
inode, size and change time) and snapshot twins (which keep inode number,
size, change time and content) no longer share inspections or merge; each
case is covered by an automated privileged cell. What remains:

- Two Btrfs snapshot copies of one provider mapped at the same time
  (for example two containers from one image on the btrfs storage driver)
  are not attached; /proc maps shows one device and inode for both, so
  the group is refused with an ambiguity gap.
- A provider on a filesystem without unique inode numbers is not attached
  once two processes map it or it is rescanned: the second observation
  refuses the whole collision group (drops it, with an ambiguity gap)
  rather than attaching either copy. This covers FUSE (virtiofs, AppImage,
  sshfs, fuse-overlayfs), NFS, SMB/CIFS/SMB2, 9p, Ceph, AFS, Coda, tmpfs
  mounted `inode32`, and tmpfs whose superblock the observer cannot see
  (a mount-namespace clone or bind mount of an observer-visible tmpfs
  resolves through the shared superblock's row instead, still
  classified from the observer's table).
- On kernels built without CONFIG_TMPFS_INODE64, tmpfs uses 32-bit inode
  numbers that can repeat after about 4 billion files on one mount;
  p11scope treats them as unique there.
- A file reached through overlayfs is classified by the overlay mount,
  not by its lower layer: overlay over a non-unique lower still counts
  as unique. Filesystems not on the non-unique list are allowed by
  default, including Lustre, GPFS, BeeGFS, OrangeFS, vboxsf, ramfs and
  hugetlbfs.
- Four checks still compare `(st_dev, st_ino)` without refusing on
  non-unique filesystems: the deep-scan mapped-file guard, the
  same-object mapping short-circuit, retained-kernel-file comparison,
  and `--exclude-module` path matching. A detail toggle on such a
  filesystem reports the provider as another file instead of a changed one
  when the pin changed.
- The inspection cache is never cleared within a capture: a device number
  reused after a Btrfs subvolume delete plus snapshot, or a squashfs image
  re-attached on a reused loop device, can hand one file's cached digest
  to another file with an equal key. A future release will key the cache
  by `STATX_MNT_ID_UNIQUE` or `name_to_handle_at`.
- A deleted subvolume's device number is reused at once by the next
  subvolume or by an unrelated tmpfs or FUSE mount. An identity kept after
  its file is released can therefore name a different file.
- The overlay copy-up case described above also reproduces on Linux 7.0.
- XFS, EROFS, squashfs, FUSE mounts, device number reuse and same-path
  files in different mount namespaces are not exercised by automated
  tests yet.

These are edge cases for typical desktop and server systems.

Provider function tables can contain NULLs, unusable entries or fewer readable
words than their version label suggests. Discovery retains usable targets
around those gaps; an unread word is never treated as an observed NULL.
Version metadata alone does not require a wider table. If the evidence cannot
justify an API name, its target remains observable as `unknown`, count-only.
Actual unavailable entries and incomplete observations remain disclosed.

A `profile` or `trace` output has no per-run marker for calls made
before a provider's probes landed, so a missed early burst reads the
same as no calls. Inside a nested PID namespace (a kind node, a
hostPID pod) a newly started process waits for the full discovery
sweep, up to about 7 s, before its provider is attached. A late
provider whose calls finished before its watch began shows that
unwatched window in the JSON (`first_seen_ns` earlier than
`since_ns`).

A process that loads a provider, makes one call within about a
millisecond, and unloads is not observed without `run --pause auto`.
On Linux 7.0.14, for the four provider shapes measured under `p11scope
run --trace` (32 runs at 0/10/100/1000 us load-to-call delays) with
the pre-0.7.0 default `--pause never`, all 32 runs missed the single call (1 of 1 missed, 0 caller-attributed),
each reporting PARTIAL with a proven drain and zero event loss: the
transient exits before discovery attaches anything (0 slots, no
modules). With `run --pause auto`, which holds the child at each
loader hit until its probes attach, the same 32 runs captured the
call every time (0 missed), but the caller stayed `Unknown executable`
(0 attributed): a one-call transient leaves no second witness to name
it. A repeat run on Fedora (Linux 7.2.9) with the same 32 runs showed
the same split: with `--pause never` all 32 missed the call
(0 attributed); with `--pause auto` all 32 captured it (0 missed) and
the caller stayed `Unknown executable`. So for bursts of this shape,
expect a load, one call, unload burst inside ~1 ms of the load to read
the same as no calls unless the child is held with `--pause auto` or
kept alive past attach. Only two kernels, four provider shapes and
`run --trace` were measured.

Container checks run for v0.5.0, each counted against an independent
call ledger: Docker shared image layers and copy-up (Linux 7.0, and
Fedora on Linux 7.2.9 with a private Docker daemon; since v0.6.0 the
copy-up cells assert the stale mapper is unknown with the
`original_file_unproven` gap and the fresh mapper exact), the kind
DaemonSet, `attach-pod` into a kind pod from the node, a pre-attached
provider in a newly created pod, a Knative pod scaled from zero, and a
node-wide late provider that stays a reported boundary. They use one
kind node; multi-node clusters, CRI-O and the cgroupfs driver are
still not exercised.

The Knative warm capture observed all 1,200 calls after attachment. The first
cold request began before probes attached and observed only 84 of 1,200 calls,
with no kernel event loss. That cold result is a disclosed pre-attachment
coverage limit; it does not establish complete cold-start capture. Warm
qualification still requires exact counts.

The final 1,800-second SYSTEM+manifest soak passed on Fedora Linux 7.2.9
with the default FULL build: a 1,860-second observation window captured
162,003 calls from each of two callers, with zero lifecycle ring loss and a
proven final drain. Maximum sampled RSS was 75.5 MiB (78.9 MiB recorded
high-water mark). Semantic accounting separately
reported 324,004 joined calls, two shed calls and 651 named-budget refusals;
key operations remained unavailable. This is a measured 30-minute workload,
not complete semantic attribution or a guarantee for other workloads. The
earlier failed exact-count/final-drain run remains a historical failure.
Longer runs (4 h, 24 h) remain unqualified. Startup and stop figures are
declared per kernel, not a product guarantee.

At high call rates the semantic lane can lose EVENTS records faster
than it drains them: when the kernel ring is full it refuses new
records (counted in `EVIDENCE_RING_LOSS`, never silently
overwritten), and the observer discloses the cumulative loss in a
`native capture events lost` gap with exact counts on the stop line
(`lost`) and in `observation.semantic_capture.events_lost`. The
counter counts records, not calls: at system/cgroup scope a refused
FORK marker counts too, and on a linked (`--key-operations`) capture
one call writes up to two records (its journal BEGIN and its END, or
an ABANDON in place of the END), so one lost call can count up to
twice. A linked capture therefore loads a 32 MiB EVENTS ring (about
3.9 s of 10,000 calls/s), the same size as the default every per-call
capture keeps since v0.7.0 (`--mode metrics` keeps 4 MiB), so the lane adds no locked kernel memory. The Joint
service drains EVENTS into a bounded userspace staging queue on every
service regardless of seal state, so a seal awaiting future input no
longer wedges the ring behind it; the queue holds at most 131,072
records and 48 MiB of ring spans (about 54 MiB worst case with
per-entry overhead). When the queue fills while the ring still holds
records, the service records the named `joint events staging
saturated` gap (identical gaps aggregate by repeats) and the ring
keeps the rest; kernel ring loss still counts any overflow, disclosed
as above. Prompt saturated-tick commits apply to
legacy lanes only; joint-machine lanes service the machine instead
and disclose loss at each publish. Measured sustained rate (one
busy 12-CPU development host, release observer): without
`--key-operations`, every call was joined at 10,000 calls/s for 5, 20
and 60 seconds with no lost records, and entry-to-apply p99 stayed at
or below 236 ms; this excludes the time until the next publication.
With `--key-operations`, the v0.6.0 measurements in
[Known limitations in 0.6.0](#known-limitations-in-060) supersede the
older lane numbers: key operations sustain 6,250 calls/s for 60 s with
exact rows, and key-operation rows lag their calls by about 1.6-1.9 s
p99 in quiet runs. (That 6,250 calls/s ceiling was measured with
the v0.6.0 bucketing bug: keys created during the capture that never
got a label were summarised instead of listed. v0.7.0 lists them; see
[Key-tracking rate ceiling](#key-tracking-rate-ceiling).)
The older 1,000 calls/s ceiling describes the pre-integration
lane, not this release. The `authority_lost` reason is still live: it
latches after a watchdog trip or disposed staged history and renders
"per-key tracking stopped" even while exact rows continue beside
counted loss (see
[Known limitations in 0.6.0](#known-limitations-in-060)).

In long system-wide runs, a live publication can rarely stop making
progress for one session or operation. The affected operations are
counted in named `not attributed` reasons while exact rows continue
for the rest, and the report marks coverage as partial. A seal
consumer stalled without tripping the lane is parked past its stall
instead: its degraded loss lands under a `joint stuck consumer parked`
gap naming the caller and the counted loss, and the frame completes.
The capture does not hang, and nothing is silently dropped.

`--prearm-module` pins the named provider before any mapping and watches
its proved offsets (`watch` on the discovery record, with `attached_at_ns`
and `unobserved_windows` merged at capture end). A quiet pre-armed interval
is a stated watch interval, not proven-exact coverage, except on an owned
`run` whose every declared probe attached at or before the barrier release
while the barrier held the child from its start and whose pause gate
completed a gap-free first epoch: that capture publishes an explicitly
empty `unobserved_windows` on the pre-armed module. A `profile` or `trace`
capture (`--pid`, `--cgroup`, `--system`; detailed and `--mode metrics`)
whose mapping-instant witness finalized `Clear` for the object with every
ordering condition met publishes one too.
Every other capture still discloses its window, including any declared stamp
dated after the release, and a missing `unobserved_windows` key claims
nothing. `run` carries no ordering-evidence proof (the witness is inert
there), nor does inventory. Spurious windows
stay possible where attribution is conservative: provider unmaps by
multi-threaded non-member processes, by remote and kthread contexts, member
migrations within the subtree, and microsecond-scale latch/torn/pending
events at close. Measured idle rate: 0 spurious windows in 186 runs on a
busy desktop and Fedora (184 `[]`, 2 honestly absent;
~1% unknown rather than a false claim). The finalize walk delays the ready
line only with `--prearm-module`: about 0.2 s extrapolated on a 300k-VMA
desktop (the pre-measurement estimate was 0.1 s), 0.71 s
measured at 1M VMAs in a guest. Limits: at most 64 watched files, the
observer must run in the initial pid namespace, LTO kernels are refused, and
the walk fails closed past its 10 s deadline. Overlay files calibrate only
when the observer's mount table names and can stat the layer directories; a
metadata-only upper additionally needs a readable
`trusted.overlay.metacopy` xattr.
Inventory accepts and retains pre-arm inputs, attaches proved offsets
through the inventory lane, and reports one interval row per input in
`prearm[]`. An in-place rewrite that preserves `(ino, size, ctime)`
at the filesystem's granularity is undetectable by the retained-fd checks;
heavier proof is later work. The witness copy-up proofs (the open-time
pin, condition 4, and the finalize re-check) share that premise: a
copy-up landing in the same timestamp tick as the lower file's ctime
leaves an equal pin.

Extensive mode (`--track-short-lived`) publishes a `gap_exe_hints`
split beside `pid_descendant_gaps`, labelled `STATIC HINT`. A hint
resolves the dead executable's identity only against paths live scans
already learned: a binary no scan ever saw (no newcomer scan before
its exit, no surviving same-binary process) classifies `unknown`, as
does anything past the published budgets (depth 2, 32 objects, 128
edges, 1 MiB per executable, 64 MiB per capture, 255-byte names).
`dlopen`-only provider use is invisible by design and reads
`no_static_link_within_scope`, never a use claim. Inventory captures
do not arm extensive mode, so they publish no split. Trace, profile
and metrics captures over `--cgroup`/`--system` publish the gap
splits; `--pid` and owned-`run` captures publish `target_exec_hints`
(one hint per validated target exec, same shape and budgets) with the
gap splits absent there. Hints never
move call or attribution shares; exit records still settle no birth,
admission, absence, or call (R57).
The kernel records a started program as device and inode number of its
file system. Two btrfs subvolumes or snapshots (two containers of one image
on btrfs storage, too) can hold different files under one such pair. Once
both were seen, every hint for that pair reads `unknown`; if only one of
them was ever seen, the hint of the other can be that of the one seen. The
same holds for a changed hard link on overlayfs.
On the kernels of openSUSE (Tumbleweed, Leap 16.0) and SUSE, which show the
device of the subvolume in the memory map where others show that of the file
system, the record of a program on btrfs meets no known file: hints read
`unknown` there, and `inventory` names no path for an executable it knows
from such a record only.

The same opt-in publishes a `gap_exit_mappings` split beside
`pid_descendant_gaps`: at exit the kernel reports the
watched-provider slots it had recorded for the leader. `mapped`
means a slot named a watched provider file with no disqualifying
refusal; everything else reads `unknown`, including two systematic
blind spots. Multi-threaded exits read `unknown`: a process with
more than one mm user never localizes its mappings, so its empty
slots are not a negative. Late watches read `unknown`: a watch
inserted between the process's exec and its exit cannot see
mappings established before it. Shared-mm exits, refused hooks,
and local faults likewise read `unknown`. Admissions and overflow
sentinels carry no verdict, and there is no "did not map" claim:
nothing here proves a process did not map a watched provider.
Under `--mode metrics` the `gap_exit_mappings` key stays absent
because instance hooks never attach there; use profile/trace for
`mapped`.
The live cell qualifying this split builds its fixtures on guest tmpfs
inside virtme-ng guests rather than under `TMPDIR`, so a host `TMPDIR`
naming the shared 9p tree cannot lend the fixtures remapped ownership
or device identity.

A provider file replaced on disk while a program still runs it (an
upgrade that unlinks and recreates the file, or renames a new file
over it) is named, not counted: the running copy keeps its old code
mapped with a ` (deleted)` maps entry the observer cannot open or
identify, so inventory names the running copy with the `replaced on
disk while running; not examined, calls not counted` gap and PARTIAL
coverage, and the program's calls are not counted. The same gap names
any other replaced executable file, not only providers. Restart the
program so it maps the on-disk file.

If the file is replaced during a running `inventory`, programs that run on
with the old file stay counted and named: p11scope still holds the file it
had read, and the kernel says that the program maps this one. Programs
started afterwards are counted with the new file. This does not work on an
overlay file system (a container's own layer), on file systems whose inode
numbers can repeat (FUSE, network file systems, 9p), or without the right to
read `/proc/<pid>/map_files`. There inventory keeps what it had counted, marks
the use as uncertain at the next pass ("absent from an incomplete scan"), and
later calls stay in gaps (`rejected demoted count`) until the program is
restarted and a new capture starts. `profile` counts through the same replacement with
PARTIAL coverage and a "provider file changed during capture" gap.
After the upgrade settles, restart the program and re-run an inventory
capture.

With `--module`, inventory never ends an edge from a missing module:
the hinted scan does not examine every mapping, so a provider a
program unloads (`dlclose`) during the capture reads as uncertain
("absent from an incomplete scan") instead of ended and "unloaded".
Without `--module`, a complete scan that proves the provider absent ends the edge as unloaded; an incomplete scan still reads uncertain.

## Planned for later versions

Shipped in 0.6.0 and no longer planned: live key operations
(`inventory --key-operations`) and promoting one endpoint to full
detail during a counter capture (`--select-endpoint`).

Shipped in 0.7.0 and no longer planned: per-key tracking for
programs started after a background caller.

Shipped in 0.7.1 and no longer planned: bounded open-handle
tables with a single acquire step (one table per lane; inventory
pins each pass through a per-pass collector table).

Shipped in 0.7.2 and no longer planned: bounded inventory-observer
caller memory on long busy-host captures — exited callers fold into
per-module `departed_use` aggregates (named identities, counts) instead
of holding retained slots, so retained callers stay bounded instead of
climbing toward the caller refusal. Also shipped in 0.7.2: inferred key
families and size classes from operation mechanisms and output lengths
(families by default, sizes behind the experimental `--key-sizes` opt-in,
post-quantum parameter sets included), and creation-template metadata
(a successful creation return promotes its own observed template cells,
and HKDF and Edwards/Montgomery keys label without a query).

- Ordering-evidence pre-arm exactness producer for non-`run` scopes,
  inventory Detailed-subset activation, and same-granularity rewrite proof
  (packet 6.13 follow-ups).
- Longer bounded runs (4 h, 24 h).
- Faster teardown on kernels without uprobe_multi.
- A per-mechanism counter view and per-mechanism key-operation rows.
- Journal/key-operation uniformity for unregistered mechanism ids
  (0.7.0): in v0.6.0 key-operation rows name only registered
  mechanisms.
- A named unknown edge for a late provider's unwatched window.
- Accounting for remaining exit-caused loader rejects that lack a
  pid-and-hook-time binding to the ended process as exit-only, to
  further cut the short-run void rate.
- Tracking short-lived processes that exit before their first binding
  (exit-time mapping verdicts shipped; full call attribution still planned).
- Following the started command's process tree under `run`
  (descendant admission and per-descendant probes, scoped to that tree
  only).
- Parallel BPF program loading for faster startup.
- File identity hardening past 0.7.0 (subvolume/snapshot joins, `inode32`
  refusal and their privileged cells shipped in 0.7.0): refusal on the
  remaining unrefused checks, pin-time classification from each view's
  mount table, a `STATX_MNT_ID_UNIQUE` cache key, and a wider filesystem
  test matrix in CI.
- Overlayfs copy-up attribution (0.7.0): the witness-proven lower
  file is attributed as its own module row (`layer: "pre_copy_up"`)
  with stale-mapping calls counted on it, and fresh calls route to the
  upper row by proof. Honest remaining gaps: without the kernel witness
  (heuristic mode, explicit userspace) the stale join stays `unknown`
  with the `original_file_unproven` gap; a spent witness budget and
  lower candidates no query proves (unopenable, unreadable, escaped, or
  simply another file) keep that gap with the refused count and each
  refusal's stage words (first eight, in stack order, rest counted);
  no path or index is published, never silent; in collapse mode
  spanning upper ranges stay unprobed with the miss disclosed, never
  counted. While both sides of a same-bytes pair stay mapped, the
  module's edges read unknown module-wide (callers of the attached
  pre side included), and the joint arbitration is order-independent
  within one pass only — a plain side admitted in an earlier pass
  still leaves a later pre side refused.
- An independent event reader for sustained 10,000 key
  operations per second with exact per-call rows.
- Broader creation-template curves and parameter sets beyond the finite
  cases shipped in 0.7.2 (planned for a later release).
- Narrower count-only windows at high key-operation rates (a later release).
- A kernel-side witness for library loads after the main thread
  exits (a later release).
- Additional post-quantum key details beyond the family and parameter-set
  inference shipped in 0.7.2.
- Cluster aggregation, telemetry, enforcement, AArch64, extra capture
  fields and syscall/network correlation.

## Prior releases

# Known limitations (v0.5.0)

v0.5.0 release builds read object attributes by default (FULL); the P0
build without attribute reads stays an explicit option. The entries
under Prior releases below retain their historical context. Current host
admission below supersedes their old kernel-floor and fallback claims.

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

Strict scale and speed limits apply to captures actually using Multi. Eligible
scoped Singles stays correct, finite and disclosed in `observation.attach` and
`evidence.attach_backend`; it does not establish Multi performance coverage.
Readiness bounds are disclosed harness parameters, never a cold-start SLA.

Measurement modes aggregate on eligible LP64 hosts, subject to independent
feature/load limits. A refused counter-mode or Detailed start exits nonzero
without writing a report or starting the requested `run` program. Latency
banks grow with
the host possible-CPU count and refuse with `counter-memory-limit`
past the per-capture kernel-map memory cap on hosts with many CPUs.
Each CPU has its own 65,536-entry return-value pool, and
saturation is reported in the collection health. Per-call
profile/trace capture stays fixed at 512 attach slots (2,112 only in
the WIDE source build).

A capture follows at most 256 provider loads and tracks at most
262,144 program images; past either limit the report carries a named
gap and reads PARTIAL (full entries below). Stopping a very large
capture can refuse its fixed 384 MiB graph pool: the stop ends as a
finite incomplete stop, with retired objects still reported attached
and the measured peak disclosed (full entry below).

A timed run shorter than the first full pass (5–10 s on a busy host)
discards the collection and reports 0 callers with a `no complete
collection pass` gap and one informational stderr line (v0.7.0
publishes the kept first collection on every scope instead). The first
calls a provider makes after a late load can be missed before its
probes land, and use before admission voids that watch (`unknown`,
`use_before_admission`). Very short-lived callers can stay unbound or
unattributed (see below); tracking them needs a later opt-in mode.
Short-lived processes missed at system scale are counted only as gaps
(`pid_descendant_gaps`); their calls through attached providers still
count. A process whose main thread had already exited when the capture
first met it is not admitted, and its calls are not counted; with `--cgroup`
it is admitted when exactly one other thread goes on.

If a process exits while loader inspection is still pending, the report may
include a `discovery_truncated` gap. Unread metadata remains unavailable;
call coverage is evaluated separately.
A post-exec instance whose semantics cannot be proven appears as a
named gap (`gap [instance semantics refused] instance_unproven`), not
a joined instance. If a multi-threaded program unloads and reloads a
provider at the same address between two scans, the capture shows one
instance; per-caller call totals are unaffected. Finalizing and
re-initializing inside one load (a `C_Finalize`/`C_Initialize` cycle)
is also one instance.

Per-key tracking is opt-in: without `inventory --key-operations`
(needs `--capture auto` or `native`) the `key operations:` line reads
`not recorded; add --key-operations`; mechanisms and API results
are reported as before. Rows need p11scope to see the process start,
or the provider load, after capture begins, may lag their calls, and
tracking may not start at all; plain counts are unaffected and a named
gap says so. An ordinary native-retirement
refusal during a `--manifest` capture ends the first stop with an incomplete
report and a nonzero exit. Uncertain native ownership stays retained and
replacement admission stays blocked; the refusal is not proof of clean detach.

In containers, a process that loaded a provider before the file was
copied up is attributed to the copied-up file and its later calls are
missed, with no marker in the output; restarting such processes is the
workaround, and the kernel identity backend does not help (full entry
below).

Identity checks through the userspace backend need extra per-file checks on
btrfs to identify mapped providers correctly. This affects
`inventory --system --identity-backend userspace` and the userspace fallback
when kernel identity is unavailable. A Fedora Linux 7.2.9 comparison of GNU
builds using Rust 1.99.1, 400 processes and 8 mock providers on btrfs completed 10
matched rounds with equal coverage. Against the earlier identity implementation,
confirm-stage p95 rose from 66.600 to 84.055 ms (+26.21%); whole-pass p95 rose from
255.444 to 288.012 ms (+12.75%). These are measured costs for that workload, not
bounds for every host. The default `--identity-backend auto` uses kernel
identity where available. Further userspace speed work is planned for 0.5.x.

On some overlayfs setups before Linux 6.8, p11scope may be unable to
prove how a provider file appears in /proc maps: the opened file and
its mappings legitimately carry different keys there, and the kernel
check that reconciles them can come back inconclusive. The provider
pin then carries the note `provider's maps rendering unproven;
callers mapping it may stay unbound`, and callers mapping that provider
may stay unbound. This key split does not happen on Linux 6.8 and later.

Provider function tables can contain NULLs, unusable entries or fewer readable
words than their version label suggests. Discovery retains usable targets
around those gaps; an unread word is never treated as an observed NULL.
Version metadata alone does not require a wider table. If the evidence cannot
justify an API name, its target remains observable as `unknown`, count-only.
Actual unavailable entries and incomplete observations remain disclosed.

A `profile` or `trace` output has no per-run marker for calls made
before a provider's probes landed, so a missed early burst reads the
same as no calls. Inside a nested PID namespace (a kind node, a
hostPID pod) a newly started process waits for the full discovery
sweep, up to about 7 s, before its provider is attached. A late
provider whose calls finished before its watch began shows that
unwatched window in the JSON (`first_seen_ns` earlier than
`since_ns`).

A process that loads a provider, makes one call within about a
millisecond, and unloads is not observed without `run --pause auto`.
On Linux 7.0.14, for the four provider shapes measured under `p11scope
run --trace` (32 runs at 0/10/100/1000 us load-to-call delays) with
the pre-0.7.0 default `--pause never`, all 32 runs missed the single call (1 of 1 missed, 0 caller-attributed),
each reporting PARTIAL with a proven drain and zero event loss: the
transient exits before discovery attaches anything (0 slots, no
modules). With `run --pause auto`, which holds the child at each
loader hit until its probes attach, the same 32 runs captured the
call every time (0 missed), but the caller stayed `Unknown executable`
(0 attributed): a one-call transient leaves no second witness to name
it. A repeat run on Fedora (Linux 7.2.9) with the same 32 runs showed
the same split: with `--pause never` all 32 missed the call
(0 attributed); with `--pause auto` all 32 captured it (0 missed) and
the caller stayed `Unknown executable`. So for bursts of this shape,
expect a load, one call, unload burst inside ~1 ms of the load to read
the same as no calls unless the child is held with `--pause auto` or
kept alive past attach. Only two kernels, four provider shapes and
`run --trace` were measured.

Container checks run for v0.5.0, each counted against an independent
call ledger: Docker shared image layers and copy-up (Linux 7.0, and
Fedora on Linux 7.2.9 with a private Docker daemon), the kind
DaemonSet, `attach-pod` into a kind pod from the node, a pre-attached
provider in a newly created pod, a Knative pod scaled from zero, and a
node-wide late provider that stays a reported boundary. They use one
kind node; multi-node clusters, CRI-O and the cgroupfs driver are
still not exercised.

The Knative warm capture observed all 1,200 calls after attachment. The first
cold request began before probes attached and observed only 84 of 1,200 calls,
with no kernel event loss. That cold result is a disclosed pre-attachment
coverage limit; it does not establish complete cold-start capture. Warm
qualification still requires exact counts.

The final 1,800-second SYSTEM+manifest soak passed on Fedora Linux 7.2.9
with the default FULL build: a 1,860-second observation window captured
162,003 calls from each of two callers, with zero lifecycle ring loss and a
proven final drain. Maximum sampled RSS was 75.5 MiB (78.9 MiB recorded
high-water mark). Semantic accounting separately
reported 324,004 joined calls, two shed calls and 651 named-budget refusals;
key operations remained unavailable. This is a measured 30-minute workload,
not complete semantic attribution or a guarantee for other workloads. The
earlier failed exact-count/final-drain run remains a historical failure.
Longer runs (4 h, 24 h) remain unqualified. Startup and stop figures are
declared per kernel, not a product guarantee.

In long system-wide runs, a live publication can rarely stop making
progress. After 6 seconds without progress, p11scope abandons that
publication with a named gap and keeps running, and the report marks
coverage as partial. The capture does not hang, and nothing is
silently dropped. Fixing the underlying stall is planned for a later
release.

## Planned for later versions

Shipped in 0.6.0 and no longer planned: live key operations
(key type and size, sign/verify per key) and promoting one endpoint
to full detail during a counter capture.

- Longer bounded runs (4 h, 24 h).
- Faster teardown on kernels without uprobe_multi.
- A per-mechanism counter view and per-mechanism key-operation rows.
- A named unknown edge for the copy-up case above instead of silent
  misattribution, and for a late provider's unwatched window.
- Tracking short-lived processes that exit before their first binding.
- Parallel BPF program loading for faster startup.
- Post-quantum key details, cluster aggregation, telemetry,
  enforcement, AArch64, extra capture fields and syscall/network
  correlation.

# Known limitations (v0.4.0)

v0.4.0 is an intermediate source checkpoint with no new binary bundles.
Its selected P0 build requires `--no-default-features --features
stub-object-attributes`: object-attribute capture is not enabled
(no BPF program reads object attributes). An ordinary source build defaults
to FULL; `--no-default-features` alone does not select P0.
In P0, every profile, metrics and trace
document discloses this as structured evidence
(`evidence.object_capture.available: false`, `reason: "not_enabled"`), and
`p11scope doctor` names it in its `object-attribute capture` row. P0 retains
bounded call/count/mechanism evidence; loss and completeness disclosures still
apply. FULL and broader installed/package qualification remain open.

The unreleased development checkpoint retains the existing metrics path when
`--counter-mode` is omitted. Explicit `counts`, `timestamps` and `latency`
requests are preparatory and refuse before capture setup. Useful public
activation of those measurement modes remains outside this checkpoint;
v0.5.0 activates them (see above).

The G21 FULL-capture wrap legs (660 rounds in 900s, pid + system) are not
qualified in v0.4.0: FULL is absent from the selected P0 build, and earlier legs
exceeded their time budget (correctness of the
wrap accounting proven through 169 fenced rounds pre-split; throughput
red at ~2.3 s/round vs 1.36 s needed). These are historical scoped results.
The T/U throughput work, shared-oracle rework and required green legs remain
acceptance work; smaller focused checks do not qualify those legs.

The full schema/consumer campaign remains open. Current exact identifiers
include `p11scope/observed-profile/v3`, `p11scope/observed-profile/v3-metrics`
and the inventory v1 family; see the
[schema-identifier rules](../RELEASING.md#version-and-schema-identifier-rules).
Their version spellings grant no cross-schema compatibility.

# Known limitations (v0.3.0)

Inventory accepts `--max-endpoints` from 1 through 8192, with the unchanged
4096 default. This is a finite, capture-lifetime physical endpoint budget;
unloading does not refund IDs. The 8192 candidate policy bound does not
qualify native attach/stop cost, supported-kernel behavior or a release
capacity envelope. Caller-pair, discovery-owner and work limits are separate,
and selecting a larger endpoint budget does not increase them. Wider public
native growth and resource measurements remain pending.

User-facing limits of p11scope v0.3.0: per-edge entry counts end to end
(DR-02 closed), load-instance continuity, and sharded discovery.
The v0.2.0 cut was qualified on 2026-10-04 (from merged and green
`s2s3-semantics`); the released v0.2.0 code adds the 128-range proof-stat pool
threshold, the buffered `-o` JSON write and the retried discover self-maps
read on top of that cut. The M1 and R4 rows below were re-measured on the
released v0.2.0 code in a quiet window on 2026-10-05; every other
v0.2.0-era measured number is the cut's. At the time, the following were
planned to move to v0.3.0: C6 (semantics, churn and capacity, 30-minute
endurance), C5b (cgroup/pod scope, namespace-aware BPF filter), C7 (V1 call
counts, 2 MiB inventory ring, kernel-side identity, allowlist-v3, BPF
nightly bump), the full measurement set M2–M7, the full §7 deferred
closure, and the §8 audit. Actual v0.3.0 contents are in
CHANGELOG.md (per-edge counts with the M2 gate, load-instance continuity,
sharded discovery, lifecycle ring, live-label fix, E16 checks);
kernel-side identity and the remaining items move to v0.4.0 per the
2026-10-08 release split.

A short measurement tier (M0, M1 at 4,096 processes, M4 churn, and the C5.6
pool) ran on the cut day (2026-10-04); its numbers are in the M0, M1, M4 and R4
rows below, with M1 and R4 since re-measured on the released code as noted
in those rows. Method for every row: Linux 7.0 x86-64, observer pinned to CPUs
10,11 (R4: 8–11, plus a released-code cell on 10,11), 3 cold + 6 warm samples
per cell (M4: 3 + 3; released-code R4 at 2 CPUs: 5 + 5), each a 30 s run
(M4: 60 s), in a quiet window (load gate 4.0), on glibc release builds
(the shipped observer is musl static-pie): the cut's candidate b16c858
for the cut rows, the released-code build aa62b87 for the re-measured M1
and R4 rows, the cut build 6abd2b7 (pool from 8 ranges) as the R4 base. Ranges below are
the min..max of per-sample p95.

## Offline inventory comparison

`inventory diff` compares the supported projection of two saved inventory v1
snapshots. Exact recorded executable paths are presentation groups; they do
not prove equal executable bytes, processes or deployments. Module SHA-256
matches content, not physical files or load instances. Host/boot, process,
physical continuity and each side's scope completeness remain unknown,
including for empty or gap-free inventories. Not observed after does not
prove removal, and an unchanged projection is not compliance evidence.

Counts remain separate lower-bound entry observations for independent windows;
no count, time, gap-repeat or budget-counter delta is computed. Missing
coverage, witnessed use without a count, loss, saturation and in-flight
entries retain their limits. Instance and detailed semantic changes are not
compared; physical-edge counts are never distributed across load instances.
Missing executable paths/digests remain unresolved rather than matched by
basename, path or build ID. Unknown clock units retain their raw numbers.

The reader accepts only regular inventory v1 JSON files and applies all five
[input limits](schema/inventory-diff-v1.md#input-and-compatibility) together.
The row ceiling does not guarantee acceptance below other bounds, and there
is no numeric report-size or RSS guarantee. Differences and unknown evidence
exit 0; that status means the comparison succeeded, not complete coverage.
See [the operator guide](usage.md#offline-inventory-comparison) for output
publication and errors. This offline capability does not qualify new live
capture behavior or establish the provenance of its input files.

## Kernels and backends

### Optimal path on 6.8 and later (uprobe-multi, probe-proven pid filter)

- What the user sees: on capable kernels the native inventory lane attaches
  each extend's new entries as one immutable uprobe-multi link per provider
  object (8 to 96 entries per link, sized so one attach call stays near
  200 ms). Stopping a system-scale capture closes hundreds of entries in
  well under a second, and `observation.retirement` reads `closed`.
- Kernels/conditions: where a functional probe (run once per capture, never
  a version check) shows the kernel links uprobe-multi and, under `--pid`,
  proves the kernel pid filter covers every thread of the target. Observed
  on Ubuntu 6.8, 6.12 and 7.x; 5.15 refuses Multi with `EINVAL`.
- Disclosure: `observation.attach` (`selection`, `mechanism: "uprobe-multi"`,
  `fallback: null`, `scope_filter: "kernel-pid+bpf"` under `--pid`), the
  start/stop lines naming the mechanism, and classic
  `evidence.attach_mechanisms`.
- Workaround: none needed; this is the default `auto` path.
- Planned: stays the optimal path. Older kernels keep correct fallbacks.

### 5.15: per-offset links, slower detach, retirement unsettled at scale

Historical measurements below predate v0.5 host admission. Stock non-Multi
hosts are outside current live support; these failures remain historical failures.
The old bounds are measurements, not a product startup SLA.

- What the user sees: every provider entry gets its own per-offset link.
  Detach costs about 18 ms per link, so a 546-link teardown runs about
  9.7 s in a 5.15 guest, and a thousand-endpoint system capture misses the
  10 s stop budget: the report is written first and reads
  `retirement: "unsettled"`.
- Kernels/conditions: 5.15, and any kernel where the Multi probe fails
  (disclosed fallback). The 18 ms/link figure is the 5.15 guest
  measurement (`detach-investigation.md`); host 7.0 Singles cost about
  73 ms/link, which is why Multi is the default there.
- Disclosure: `observation.attach` (`mechanism: "per-offset"`, `fallback`
  naming the probe failure), `observation.retirement: "unsettled"` plus
  the `native capture retirement unsettled` gap, and the stderr detach
  progress lines.
- Workaround: none; on kernels without uprobe_multi the stop stays
  correct but slow, and the report names the per-offset fallback.
- Planned: v0.3.0 only if 5.15 system-scale stop time matters
  (5.15-only reaper, DR-C511-REAPER, gated on the Multi probe failing).
  Otherwise stays a documented correct-but-slow fallback per the
  kernel-tier directive.

On kernels without uprobe_multi (5.15, 6.1), stopping a capture with many
probes closes the probe links one at a time: about 18 ms per link in a
5.15 guest and tens of ms per link on newer hosts using single links
(host-dependent; for example, 4,227 links take roughly 1.3–5 minutes).
The stop stays correct and finite with no cap: once the estimate reaches
2 s, p11scope prints one up-front estimate line (`up to about N s`,
computed at 120 ms per link, the slowest measured rate rounded up, so
most hosts finish well before), then the usual per-second
progress, and a second stop signal stops waiting and leaves the kernel to
finish the remaining closes after exit. Measured on Fedora 7.2.9
(5 vCPU) with the release candidate at 8,194 per-offset links (the
singles path; `--attach-backend singles` selects it where multi-attach
is available): attach 41 s, stop (link release) 339 s, about 41 ms per
link. Nearly all of the time is the kernel waiting, and it differs from
kernel to kernel: 418 links took 6 s on 6.9.12, 14 s on 6.8.0-142, 20-22 s
on 7.4.0, 23-24 s on 6.6.161 and on 6.12.111 (guests with 4 vCPU), and
16,387 links took 1,770 s (108 ms per link) on an ARM64 host with
6.12.0-207.

The inventory post-report detach line (`output attempts finished;
detaching the remaining native probes …`) states the remaining
Singles wait as an upper bound at the same 120 ms per link; on a fast
host the detach finishes well under the estimate. A second stop signal
after the report stops the userspace wait (status 128 + signal); the
kernel still releases the remaining probes on process exit, which may
take as long as the estimate, so the shell may wait too.

### 5.15: physical-identity controls and non-leader exec unqualified

Historical measurements below predate v0.5 host admission. Stock non-Multi
hosts are outside current live support; these failures remain historical failures.
The old bounds are measurements, not a product startup SLA.

- What the user sees: on 5.15 only, four privileged regression cells fail
  that pass on 6.8+. `privileged_task4_detailed_physical_identity_controls`
  and `privileged_task4_inventory_physical_identity_controls` pin two
  byte-identical provider files at distinct inodes, spawn an owned caller
  per file, and prove each caller executes its own physical object; the
  proof fails (`owned caller executes a different physical object`).
  `privileged_detailed_failed_nonleader_exec_preserves_start_and_image`
  and
  `privileged_detailed_nonleader_exec_cleans_old_tid_before_same_session_rebind`
  exec a worker thread (non-leader exec, failing and succeeding) and
  require the provider's executable mapping at the pinned file offset to
  still be present afterwards; it is absent (`actual provider executable
  mapping contains the probed file offset`). Per-copy module attribution
  and exec-handoff accounting are therefore unqualified on 5.15: treat
  same-bytes/distinct-inode provider copies as undistinguished there, and
  calls held across a non-leader exec as unaccounted.
- Kernels/conditions: 5.15 only. Ubuntu 6.8, 6.12 and 7.2 pass all 61
  privileged library cells (57/61 on 5.15).
- Disclosure: the four failing cells; no product gap marks this at
  runtime — this entry is the disclosure.
- 5.15 captures qualify without per-copy or exec-handoff claims;
  those claims are available on 6.8+.
- Planned: v0.3.0 (diagnose the 5.15-only failures; qualify or bound).

### 6.6 to 6.9.11 thread-exact pid filter

- What the user sees: under `inventory --pid`, `auto` keeps per-offset
  links bound to the target where the kernel Multi pid filter is not
  proven (Linux 6.6 to 6.9.11 shipped a thread-exact filter; the probe
  also requires that a forked child process does not fire).
- Kernels/conditions: `--pid` on kernels without a proven pid filter.
- Disclosure: `observation.attach.scope_filter: "perf-task+bpf"`, and the
  in-BPF PID guard stays as a second check either way.
- Workaround: none; the fallback is automatic and honest.
- Planned: stays as the capability-gated fallback.

### Classic `--pid` backend tiers (probe-decided; DR-CLASSIC-PID0 fixed)

- What the user sees: classic `profile`/`trace --attach-backend auto` no
  longer reads the 6.9 version floor (DR-CLASSIC-PID0, fixed in v0.2.0).
  On an eligible host it can use scoped per-offset links with the reason
  disclosed; with a proven kernel pid filter it uses uprobe-multi with pid = target
  (never pid 0); elsewhere under `--pid` it uses per-offset links bound
  to the target.
- Kernels/conditions: classic `--pid` on any kernel; multi needs the
  filter proven (every thread of the target, no other process).
- Disclosure: `evidence.attach_backend` (selection, fallback reason,
  `--pid` scope filter) in profile reports and the trace terminal
  record, plus a stderr line before the readiness line on fallback.
- Workaround: none; the selection is automatic and honest.
- Planned: classic system/cgroup Multi on 6.6–6.8 is probe-gated but not
  yet qualified on those kernels (DR-CLASSIC-F4-66-68, v0.3.0).

### Startup includes sequential BPF program loading

Historical measurements below predate v0.5 host admission. Stock non-Multi
hosts are outside current live support; these failures remain historical failures.
The old bounds are measurements, not a product startup SLA.

- Historical measurements cover discovery to the `capturing:` line,
  rather than complete observer startup. FULL default, 208 probes,
  4 vCPUs: 6.6.157 4.5–4.9 s,
  host 7.0 6.25–6.6 s, 6.1.188 16.7–17.4 s, 5.15.221 17.0–20.2 s;
  0-probe runs take the same time (5.15 14.8–21.5 s under host load),
  showing that these historical runs spent most startup time loading
  programs, rather than attaching probes.
- Current FULL32 setup-only samples on Linux 7.0.0-38-generic with 12 visible CPUs
  took 7.512, 13.133 and 17.217 s from observer launch to readiness.
  The 7.512 s attempt had no usable syscall attribution. A separate
  complete 13.133 s measurement attributed 96.5% of its post-discovery
  interval to `BPF_PROG_LOAD`; it did not distinguish verifier, JIT or
  other work inside that syscall. No GO was released in these diagnostics.
- **Owner-approved test allowance, 2026-10-28:** use a 20 s observer
  readiness bound for the harness's existing modern-kernel timer class,
  preserving the preliminary borrowed-workload allowance at 8 s. Both
  legacy timer allowances stay 30 s; that is historical test policy,
  not permission to run capture on an ineligible non-Multi host.
  The original 8 s FULL32 failure and three unrun cells remain unchanged.
  These setup samples do not qualify calls, privacy, counts or zero loss.
- In the FULL32 object cell, the 6 s capture, native fixture's 30 s GO
  deadline and 30 s stop bound remain unchanged. The native GO clock
  starts before observer startup;
  a 20 s observer allowance does not guarantee the remaining setup and
  stop-to-GO work fits. Missing either real readiness or GO still fails.
- Disclosure: this entry and the canary harness's declared
  per-kernel readiness bound, printed up front in every run as
  `CANARY_READY_BOUND_DECLARED kernel=... seconds=...`. No environment
  variable can replace the declared timer.
- Workaround: none; missing real readiness or GO still fails.
- Planned: parallel program loading stays an optional later speedup,
  not a correctness fix.

## System scale and performance

### Pass time at 4,096 processes (M1) — 1.61–1.70 s p95, over the 1 s target

- What the user sees: a 4,096-process / 1,000-caller `--system` pass takes
  about 1.61 s native and 1.70 s scan on the released code (pass p95, warm-cell
  medians: native 1,613 ms, range 1,567–2,418 ms, including one slow
  sample at 2,418 ms; scan 1,702 ms, range 1,574–1,916 ms). Native adds
  no measurable cost over scan. At 448 processes / 300 callers the pass
  p95 is about 0.30 s in both lanes (native 297 ms, range 291–409 ms,
  including two slow samples at 373 and 409 ms in one unit; scan
  296 ms, range 290–297 ms). At 4,096 the longest stage is confirm
  (identity proofs) at ~1.06–1.10 s, then sweep at ~0.52 s. RSS peaks at
  ~69 MiB (native) / ~59 MiB (scan) at 4,096 and ~40 MiB / ~15 MiB at
  448; FDs peak at 1,051 / 1,012 and 350 / 312. Newcomer admission age
  was not measured in this tier. The < 1 s target at 4,096 is not met:
  the pass is still about 0.6–0.7 s over it.
- History (the cut): the 4,096 pass p95 was about 2.20 s in both lanes
  (native 2,202 ms, range 2,184–2,248 ms; scan 2,204 ms, range
  2,198–2,708 ms, including one slow sample at 2,708 ms); 448 was about
  0.34 s (native 337 ms, range 335–558 ms; scan 335 ms, range
  332–340 ms). Absolute pass times shift with host state between
  campaigns (the cut's product code measured 1.80 s scan at 2 CPUs in
  the re-measure window, build 6abd2b7, against 2.20 s in its own window,
  build b16c858), so the cross-campaign drop
  overstates the code effect; the interleaved R4 A/B below is the clean
  measure of it.
- Kernels/conditions: `--system --capture scan` and `native` at 448 / 4,096
  processes, churn 0, 3 cold + 6 warm 30 s samples per cell.
- Disclosure: `P11SCOPE_STAGE_TIMINGS=1` per-pass stage timings, the
  `observation` block, and this row. `P11SCOPE_PROOF_STAT_THREADS=N`
  (diagnostic, `--system` only, read once per run): unset keeps the
  default (usable CPUs, at most 4); `0`/`1` forces the serial proof
  path; a decimal `N` uses at most 4 threads (a leading `+` and
  surrounding whitespace are accepted); anything else keeps the
  default. When set, one stderr note per run, not per pass, reports
  the value used, or that the value was ignored. Since v0.3.0
  (unreleased) it applies only on the serial path (see the next knob).
  `P11SCOPE_SHARD_THREADS=N` (diagnostic, read once per run, same
  parsing and stderr note): the threads the `inventory --system` sweep
  and confirm stages may shard over. It also covers the phase-1 maps
  sweep of `--cgroup` and `--system` capture discovery past
  `--max-scan-pids`. Unset keeps the default (usable CPUs, at most 4);
  `0`/`1` forces the serial path of both stages exactly as before
  sharding (with the proof-stat pool).
- v0.3.0 (unreleased): past the deep-scan cap, the sweep and confirm
  stages run on up to 4 threads (the observer's usable CPUs), one
  contiguous pid range of at least 256 pids per thread. Every budget
  charge, ceiling and loss is then replayed in pid order on one thread,
  so the result is the serial one. A confirmation whose thread's copy of
  the budget had already spent more than the capture budget is redone
  live on that one thread. Under a ceiling the threads can read past the
  point where the serial path would stop; those extra reads are never
  charged or published. Indicative, single host (2 cores with
  SMT, Linux 7.0, btrfs, scan lane), interleaved serial and sharded runs
  at 4,096 processes with both stages sharded: the pass p95 drops from
  about 1.06–1.09 s to about 0.61 s on CPUs 8–11 (sweep p95 about
  545 ms to 220 ms, confirm about 475 ms to 345 ms) and from about
  1.06 s to about 0.75 s on CPUs 10,11, with identical output.
- Workaround: none; the pass stays over the 1 s target with the
  stage timings above.
- Planned: the 1 s route is v0.3.0 kernel-side identity (C7). M1 at 10,000
  and the ≤15%-over-scan gate move to v0.3.0 with it.

### Proof-stat pool benefit (C5.6 R4) — serial below 128 ranges: −230 ms at 2 CPUs, −625 ms at 4 CPUs

- What the user sees: the bounded per-collection `map_files`
  proof pool (at most 3 scoped workers) engages only for a batch of 128 or
  more ranges (`MIN_PARALLEL_BATCH`, was 8). Typical per-process batches
  are 30–45 ranges, so by default a pass behaves like the serial path.
  Results are identical by construction; only wall time differs. Why: on
  the author's host (2 physical cores with SMT, Linux 7.0, btrfs) the
  channel round-trip per process (~85 us) cost more than the ~114 us of
  `fstatat` it parallelized. A clean same-history A/B (released code aa62b87
  against the cut 6abd2b7, interleaved, scan lane, 4,096 processes)
  measured, as pass p95 warm-cell medians: at 2 CPUs (10,11) 1,797 ms
  pooled vs 1,568 ms serial (ranges 1,761–1,818 ms and 1,536–1,925 ms,
  the serial range including one slow sample at 1,925 ms), a gain of
  about 230 ms per pass, nearly all of it in confirm (1,249 ms vs
  1,041 ms); at 4 CPUs (8–11) 2,220 ms pooled vs 1,595 ms serial (ranges
  2,178–2,240 ms and 1,559–1,839 ms, including one slow serial sample at
  1,839 ms), a gain of about 625 ms per pass, nearly all of it in
  confirm (1,672 ms vs 1,058 ms). Sweep is unchanged within noise.
  The 2-CPU gain is
  smaller than the indicative experiment's ~350 ms on a hotter host; the
  4-CPU gain matches its "more at 4 CPUs".
- History (the cut): scan pass p95 at 4,096 processes was ~2.30 s with the
  cut's candidate (warm median 2,309 ms, range 2,282–2,329 ms) against
  ~2.02 s with the pre-pool build 570eb7d (warm median 2,035 ms, range
  2,031–2,087 ms). That was not a clean A/B (570eb7d predates other
  slices); the same-history campaign A/B above is the clean answer: the
  pool did not help on this shape.
- Kernels/conditions: `--system` with maps-matched callers past the
  deep-scan cap, scan lane on CPUs 8–11 (2 physical cores with SMT) and
  on CPUs 10,11 for the released-code 2-CPU cell, on kernels where `map_files`
  proofs run. The pool can still engage for a process mapping 128 or more
  examined ranges; its benefit there is not measured.
- Disclosure: stage timings (`confirm`), this row.
- Workaround: none needed; small batches are serial.
- v0.3.0 (unreleased, not measured): only executable ranges are proved
  (A6, above), about one range per mapped library instead of 30–45 per
  process, so batches reach the pool threshold even more rarely. When the
  confirm stage is sharded (C7 A5: two or more usable CPUs and at least
  512 swept processes) the pool is not used at all; it runs only on the
  serial path (`P11SCOPE_SHARD_THREADS=1`, one usable CPU, or a smaller
  sweep).
- Planned: Cross-pass caching stays out (R-C56-1: inode reuse makes it
  unsound); kernel-side identity is v0.3.0 (C7).

### Stage A continuity-hook overhead (1d) — ~280-415 ns per mapping event; metrics skips the hooks

- What the user sees (v0.3.0, unreleased): while a profile/trace capture
  is live, its three mapping hooks (`uprobe_mmap`, `uprobe_munmap`, and
  the `copy_vma` fexit) fire on every file-mapping event system-wide.
  Workload-side ABBA medians on the measured host (below): watched
  provider-file churn +1,030 ns per mmap+munmap op (+26.5%, range
  4,849–5,183 vs 3,826–3,922 ns/op) and +1,119 ns per mremap op
  (+33.8%, 4,358–4,516 vs 3,240–3,337 ns/op); unrelated-file churn +782
  ns per mmap+munmap op (+20.4%, 4,566–4,814 vs 3,805–3,865 ns/op) and
  +831 ns per mremap op (+25.3%, 4,097–4,143 vs 3,264–3,303 ns/op).
  Per hook event (2 events per op): about 515 ns watched and 391 ns
  unrelated, of which BPF run-time accounts for about 416/410 ns
  watched and 282/280 ns unrelated; the ~100 ns/event remainder is the
  fentry trampoline, which `run_time_ns` does not time. The miss path is
  not "one hash miss": five CO-RE reads plus two array lookups precede
  it. Metrics (aggregate-only) captures never attach the hooks (the 1d
  gate): they never join per-call records to load instances, so they
  neither pay nor charge the tax. Eight-worker parallel churn could not
  resolve the effect (shared-file lock contention inflates the base to
  ~10 µs/op with ±9% spread; the +100/+215 ns/op deltas sit inside the
  noise), but BPF-side per-event cost rose under contention (602 ns
  watched, 424 ns unrelated), so the tax grows when the host is busiest.
- Scale (D1 deviation, 2026-10-06): the 1d plan called for churn "at
  4,096 processes"; the campaign ran single-process churn plus 8-worker
  parallel cells only. Contention already raises the per-event cost
  (BPF run-time 602 ns watched / 424 ns unrelated under p8 vs 416/410
  and 282/280 ns solo), so the medians above are plausibly a
  system-scale LOWER bound: expect the per-event tax to grow, not
  shrink, toward full scale. A 4,096-process cell is deferred to the
  Stage 5 qualification windows (M1-4096/M1-10k); see DR-T3A-7.
- Kernels/conditions: any kernel where the hooks attach (non-LTO with a
  readable `/boot/config`; LTO or unverifiable status refuses, as
  before). Campaign: Linux 7.0.0-34-generic x86-64, AMD Ryzen AI 9 HX
  PRO 370, 12 CPUs, commit 301dde4 (binary sha256
  cf6dbcb7e8fcddba14ca0b44991420c169307c3384a507f8a7e7cac902ba843f),
  2026-10-06, low-load host (load gate 4, kind paused),
  `scripts/bench-stagea-overhead.sh` defaults (OPS 1,000,000, 6 cells,
  56 valid samples, ABBA within a round with the starting arm alternating
  per round; off-arm drift under 1% on every resolved cell). Reproduce:
  `flock /var/tmp/p11scope-ws-tmp/privileged.lock
  scripts/bench-stagea-overhead.sh` on that commit (the two scripts are no
  longer in the current tree), then
  `scripts/bench-stagea-overhead-analyze.py` on the campaign log with
  `--manifest` (the campaign writes `$WORK/campaign.manifest.json`; the
  pre-manifest 1d log re-validates against a derived manifest with legacy
  stdout completion — same MATERIAL table).
- Disclosure: none in product output (no reader consumes the refusal
  yet; Stage B will); `bpftool prog show` names the three attached
  `p11_inst_vma_*` programs while a profile/trace capture is live, and
  metrics sessions carry the internal refusal
  `aggregate-only (metrics) sessions never join per-call records to load
  instances (Task 1d overhead gate)`.
- Workaround: `metrics` mode for the lowest overhead (no hooks attached);
  profile/trace pay the per-event tax above while live.
- Planned: stays gated (metrics skips; profile/trace attach). Open for
  the owner: if the profile/trace-time tax matters on churn-heavy hosts,
  attach the hooks only while Stage B routing is armed, or add a
  documented operator opt-out.

### Per-edge counting overhead (M2) — immaterial on every cell; DR-02 closed

- What the user sees (v0.3.0, unreleased): the native lane counts every
  entry (V1 non-fetch atomic add in `CALLER_USE`, plus the per-pass
  count-refresh reader and counted publish). Workload-side ABBA medians
  on the measured host (below) show no resolvable tax: 1-thread call
  churn -6.0 ns/call (-0.20%, range 2,992–3,064 vs 2,980–3,070 ns/call),
  4-thread +34.4 ns/call (+0.27%, 12,371–13,084 vs 12,438–13,121),
  12-thread -115.2 ns/call (-0.29%, 38,197–45,067 vs 37,994–40,733),
  12-thread padded -76.0 ns/call (-0.19%, 36,633–40,417 vs
  38,267–51,284), and unrelated mapping churn beside an idle capture
  -21.6 ns/op (-0.61%, 3,420–4,022 vs 3,437–3,934 ns/op). Paired medians
  (20 ABBA pairs per cell) read -0.09%, +0.01%, +0.17%, -0.02% and
  -0.44% with bootstrap 95% CI uppers of +0.32%, +0.23%, +1.00%, +0.53%
  and +1.87% — every cell far inside the M2 bar (paired median ≤5% of
  the BASE observed call cost, CI upper ≤10%). BPF program time is
  identical across arms (270/271, 468/466, 787/779 and 780/788 ns/event
  on the four call cells; exactly 1.00 entry events per call): the +1
  XADD sits far below the ~270 ns program body and below run-time
  quantization, and the per-pass refresh adds no resolvable cost at one
  row. Count exactness held on every counted sample: 0 errors over 80
  on-arm samples, each edge exactly TOTAL+2*THREADS+1. For context, the
  native entry path itself costs ~2.4 µs/call at t1 (observed ~3.0 µs
  vs unobserved 0.62 µs: the uprobe trap plus the entry program, paid
  with or without counting) and SoftHSM2 contention dominates t12
  (~39 µs/call observed vs ~30 µs unobserved on either arm).
- Kernels/conditions: any kernel where the native lane attaches.
  Campaign: Linux 7.0.0-34-generic x86-64 on a VM (microsoft), AMD Ryzen
  AI 9 HX PRO 370, 12 CPUs, commit cbd1c65 (candidate sha256
  40615595c0521271700f1d2ab40f92576c495c639d3eba34de515753cda26196;
  witness-only base c34b4d4 sha256
  30e8db074de4b7df1338fe17a91b3e4ffce435a5e5eda9bf14b27bbda1d10a85),
  2026-10-08, low-load host (load gates 4/4, kind paused, builds paused),
  `scripts/bench-count-overhead.sh` defaults (5 cells, 250 valid
  samples, ABBA within a round with the starting arm alternating per
  round plus one unobserved sample per round; off-arm drift ≤1.11%;
  lane multi on every observed sample; no exclusions). Reproduce:
  build the base once (`git archive c34b4d4`, release build) to
  BASE_BIN, then `flock /var/tmp/p11scope-ws-tmp/privileged.lock
  scripts/bench-count-overhead.sh` on that commit, then
  `scripts/bench-count-overhead-analyze.py` on the campaign log.
- Disclosure: the counts are the feature (`entries.count` with
  `coverage.state counted`); the overhead is disclosed here only.
- Workaround: none needed (immaterial). `--capture scan` avoids the
  native entry cost entirely but loses per-edge use.
- Planned: none (gate PASS). DR-02 closed by C4 + C5 + this gate. Open
  for the owner: per-guest counting-cost cells ride with the Stage 5
  qualification windows (counting exactness on 5.15 is already proven
  by the C34 campaign, 3/3 with identical finals).

### Harness validity (M0) — PASS

- What the user sees: PASS: all 5 legs classified as expected (29 of 29
  tier-1 units valid): a correct ledgered SoftHSM2 `--pid` capture, an
  induced-loss cell (3,000 exec/s) read as lossy, a killed-sampler cell
  read as missing, a dead-pid refusal read as refused, and a correct
  no-observer control. The released-code M1/R4 campaign re-ran the same gate:
  PASS, 43 of 43 units valid on the first attempt.
- Kernels/conditions: candidate binary, low-load host, one 30 s sample per
  leg (64-process cells; loss and control in the host namespace).
- Disclosure: campaign receipt; invalid runs are kept with reasons.
- Workaround: none.
- Planned: landed in the v0.2.0 short tier.

### 10,000-process cadence

- What the user sees: the sweep alone costs about 0.9 s, so a 10,000-process
  pass may stay over cadence even with the C5.6 pool. No v0.2.0 number is
  claimed.
- Kernels/conditions: `--system` at 10,000 processes.
- Disclosure: stage timings, pass duration, newcomer queue age.
- Workaround: none; over-cadence passes still disclose stage
  timings, pass duration and newcomer queue age.
- Planned: v0.3.0 (C7 kernel-side identity; M1 at 10,000).

### Lifetime identity/ticket budget 262,144 (DR-06; 16,384 before v0.7.0)

- What the user sees: long `--cgroup`/`--system` captures of busy hosts can
  spend the 262,144-identity budget (about 14 hours at 5 new processes/s,
  about 3.6 hours at 20/s); later processes get no identity: the capture
  prints `p11scope: kernel could not give a process an identity (N refused
  so far; lifetime budget of 262144 identities spent); ...`, counts each
  refusal in `evidence.kernel_control.identity_unavailable` with
  `identity_budget_exhausted: true`, and inventory callers show a `usage
  coverage health regression` gap naming the refused identity counts.
  (Quoted wording before v0.7.0: `... (lifetime budget of 16384 identities
  spent); ...` with no refusal count.)
- Kernels/conditions: all kernels; Detailed `task_newtask` fork-wrapper
  ticket burn in `--system` Detailed subsets is unmeasured.
- Disclosure: `evidence.kernel_control` (`identity_budget_exhausted`,
  `identity_unavailable`, `owner_admission_failures`), gaps, `PARTIAL`.
- Workaround: bound the capture (`--duration`).
- Planned: reusable identity slots are not in 0.6.0; v0.6.0 keeps
  the 16,384 budget with the named gaps above. v0.7.0 widens the budget
  to 262,144 per capture, still never reused; ticket recycling (bank
  epoch rollover) is planned for a later release.

### Provisional P/N defaults (DR-07)

- What the user sees: `P = 65,536` caller pairs and `N = 4,096` endpoints.
  Both are the production defaults (P: `DEFAULT_CALLER_PAIRS`; N: the
  inventory endpoint budget); neither is tuned yet, so wrong values give
  refusals at scale or wasted memory.
- Kernels/conditions: large endpoint/owner populations (>256 owners,
  >6,530 endpoints).
- Disclosure: the coverage reasons `the CALLER_USE seen set is full
  (n/65536 pairs)` / `… went unrecorded past the pair limit` (watches
  withheld), refusal gaps, `observation.native_witnesses`.
- Workaround: none in v0.2.0; refusals are explicit.
- Planned: v0.3.0 (initial tuning in C3, re-tune in C5 R2 after occupancy
  measurements).

### Loader contexts: 256 live per capture, freed slots recycled under pressure (X-1)

- What the user sees: freed and tombstoned loader slots are reused
  under pressure (lowest freed slot first), so churn alone no longer
  exhausts the registry. Only 256 simultaneously live contexts refuse
  further arms, with a named gap: `evidence.discovery_truncated`
  counts it (`N discovery records truncated`), `evidence.skipped` keeps
  the entry (`live loader arming`, or `owned initial-set discovery` on
  the owned path, with `loader context capacity 256 is exhausted`; an
  owned run's descendant refused at the 248-context reserve line names
  the reserve instead: `loader contexts 249-256 are reserved for the
  run's own command; a descendant arm past 248 was refused`),
  `evidence.loader_discovery.strategies.unavailable` counts it, and the
  report reads `PARTIAL`.
- Kernels/conditions: all kernels; compounds per-process loader hooks
  (`OneProcess` scope, deep-scanned views only).
- Disclosure: `discovery_truncated`, `evidence.skipped`, `PARTIAL`.
- Workaround: longer-lived providers.
- Planned: reusable loader contexts are not in 0.6.0; they landed in
  0.7.2 (freed slots recycle under pressure; only 256 simultaneously
  live contexts exhaust the registry).

### Stop-time graph pool is one fixed 384 MiB accounting limit

- What the user sees: the stop sequence accounts the collected call graph
  against one fixed 384 MiB limit, sized for 8,192 endpoints, whatever
  `--max-endpoints` is set to. A stop that would exceed it ends as a
  finite incomplete stop, with the retired objects reported attached and
  the measured peak disclosed.
- Kernels/conditions: all kernels; the stop of a large capture.
- Disclosure: the incomplete-stop report with the measured peak.
- Workaround: none; the incomplete-stop report with the measured
  peak stands.
- Planned: stays one fixed accounting limit for every `--max-endpoints`
  value.

### Scan-induced target stalls unmeasured (DR-39)

- What the user sees: system-wide scanning may stall monitored workloads
  (research measured 0.097 ms → 8,020 ms target stall without
  rate-limiting/dedupe). No v0.2.0 rate limit or dedupe is claimed.
- Kernels/conditions: `--system` scans of large process sets.
- Disclosure: none yet beyond stage timings; M6 moves to v0.3.0.
- Workaround: none; target-side stall stays unmeasured.
- Planned: v0.3.0 (C5 R1: measure target-side stall against an unobserved
  control; rate-limit/dedupe if shown).

## Capture loss and coverage

### Lifecycle ring loss under exec churn (M4) — clean at 100 and 1,000 exec/s; 8 MiB ring since v0.6.0

- What the user sees: at 448 processes, native lane: 100 exec/s loses
  nothing (0 lifecycle and 0 ring loss in all 6 samples); since v0.3.0
  (unreleased) 1,000 exec/s also loses nothing (0 ring loss, 0 demoted
  edges, sticky unproven share 0.0, 0 recovery rescans in all 6
  samples; lifecycle high-water 4–8% of the ring). Previously (v0.2.0,
  64 KiB ring) 1,000 exec/s lost about 100 ring records per minute
  (84–117 across 6 samples), demoted 55 edges per minute-long capture
  with sticky unproven share 1.0, and ran 1 recovery rescan per
  capture. Any loss stays disclosed (`health_unproven`, demoted edges,
  the gap). The 2 MiB ring holds about 2,260 920-byte records, and the
  lane does not drain while a pass applies its scan, attaches entries,
  or reads usage. With the sweep and confirm stages sharded (v0.3.0,
  unreleased), 1,000 exec/s at 448 and at 4,096 processes also loses
  nothing: 0 ring loss, 0 malformed records and 0 recovery rescans in
  all 12 samples (3 rounds of 1 cold + 1 warm per size), high-water
  6–11% of the ring, with one cold 448-process sample at 37%. Churn 0
  cells were not measured in this tier.
- Since v0.6.0 the inventory ring is 8 MiB (about 9,100 records) and the
  lane also drains it while the semantic lane starts. A Joint startup
  under heavy unrelated churn (2 MiB ring, 8,192 held records) lost
  17,977 lifecycle records before the first pass, so both bounds were
  raised: 8 MiB of locked kernel memory per inventory capture (was
  2 MiB), and up to 32,768 held records in user memory (about 29 MiB,
  allocated only as records arrive; was 8,192, about 7.2 MiB).
- Headroom is bounded by pass length, not by the ring alone: while a
  pass collects, the lane holds at most 32,768 drained records and then
  stops draining, so at 1,000 exec/s (about 2,100 records/s) a pass
  absorbs about 15 s of held records plus about 4 s of ring. The
  measurements below used the 2 MiB ring and 8,192 held records. The peak
  fill came at the first pass in every sample above. On a contended
  host (builds running; excluded from the numbers above) cold first
  passes with 3.1–3.5 s of deep scan peaked at 73–79% of the ring with
  no loss, and one pass with 5.7 s of deep scan (load 21) filled the
  ring: 7,557 records lost, 55 edges demoted, 3 recovery rescans, all
  disclosed as below.
- Kernels/conditions: `--system --capture native` under unrelated exec
  churn, 3 cold + 3 warm 60 s samples per cell, host kernel
  7.0.0-34-generic.
- Disclosure: `observation.lifecycle` (`records`, `ring_loss`, `malformed`,
  `failed_quanta`, `recovery_rescans`), the `native capture lifecycle
  evidence lost` gap, sticky demotion of `watched_no_use`, and an immediate
  bounded recovery rescan (never two in a row). The ring's high-water
  fill is `P11SCOPE_STAGE_TIMINGS=1` stderr telemetry only (pass lines
  and stop line), not a schema key.
- Workaround: none; the loss stays explicit with its demotion rate.
- Planned: the v0.2.0 numbers landed in the short tier; the 2 MiB
  inventory-only ring (C7 B2) removed the 1,000 exec/s loss. At 3,000
  exec/s and beyond any loss stays explicit, with its demotion rate
  published.

### Busy hosts: skipped mapping hooks start new coverage eras (v0.6.0)

- What the user sees: on a busy host the kernel can skip p11scope's
  mapping hooks (a preempted hook counts a recursion miss). Each skip
  starts a new coverage era: calls in flight are counted as unattributed
  (`fault_era`), and key-operation tracking ends for keys that existed
  before the skip, with a named gap. Each running program's load is
  proven again; a load whose mapping is unchanged keeps its instance
  row (and ID). In an inventory report that row reads `uncertain` /
  `semantic_loss`, as any row crossing a coverage era does: a
  same-address reload hidden by the skip would merge into it. The stop
  line's `eras` count tells these runs apart from runs without skips. A
  changed load gets a new row. Call totals stay exact.
- Measured: under deliberate CPU contention (5 busy loops on a 5-vCPU
  VM, 1,000 calls/s, 60 s) about 1,700-2,800 map and 5,400-5,900 unmap
  misses; 91-93% of calls were joined and the rest were counted as
  unattributed. Before v0.6.0 the first miss ended attribution for the
  rest of the capture.
- Disclosure: the stderr stop line ends with `hook misses N, eras N,
  instances N`; the `semantic calls unrouted` gap counts `fault_era`
  calls; the Joint gap names `joint_seal_fault_changed_history_loss`.
- Workaround: none; the loss stays explicit with its
  counted misses.
- Planned: moving the mapping hooks off preemptible trampolines
  (v0.7.0 list).

### Data-only mappers are not callers; copied code is not inventoried (A6)

- What the user sees: since v0.3.0 (unreleased), a process is a caller of a
  provider only when its `/proc/<pid>/maps` shows an executable (`x`)
  mapping of the provider file and that range passes the identity proof.
  A process that maps the file only without `x` (a scanner or backup tool
  `mmap`-ing it read-only, or a loader between its first `r--` mapping and
  the text) is excluded: no edge, no attribution loss, no coverage gap. A
  process caught mid-`dlopen` is picked up by the next pass.
- Kernels/conditions: all. Changed in v0.3.0 for callers past the
  deep-scan cap (maps matches); a deep scan always required an executable
  mapping.
- Not a spoofing path: an edge still needs the target's own executable
  range, read inside its pidfd/start-time pin and proven against the
  observer's held file. Only the target, or something with ptrace-level
  control over it, can change its mappings.
- Evasion limit: p11scope is an observer, not a security boundary. A
  process that deliberately avoids a file-backed executable mapping of the
  provider (it `read()`s the provider into memory, or copies its code into
  anonymous executable memory) is not inventoried in v0.3.0, and was not in
  earlier versions either. Uprobes on the provider file do not see copied
  code either.
- Disclosure: none; exclusion is the definition of a caller, not a loss.
- Workaround: none needed for ordinary loaders.
- Planned: none.

### Mechanism approval union past 1,024 publishes an official-first subset (v0.6.0)

- What the user sees: the `MECH_SHAPE` map holds 1,024 mechanism ids. When
  the approval union (the official PKCS#11 3.2 catalog plus the configured
  registry) exceeds that, the session publishes the official catalog first
  and then registered ids in ascending order up to the cap, instead of
  refusing to start. Unpublished ids count through the existing unregistered
  path (counted, never decoded). With the shipped registry (465 approved)
  nothing is unpublished.
- Kernels/conditions: all; a registry-growth event, not reachable today.
- Disclosure: `evidence.unpublished_mechanisms` (count, 0 when nothing was
  shed), the `unpublished mechanisms` gap, and `PARTIAL` when nonzero.
  Render-side shape notes are computed over the published subset only.
- Workaround: none needed; the capture continues with the subset.
- Planned: the cap follows the map; growth past it stays a count-gapped
  subset, never a refusal.

### Settlement always `unsettled`

- What the user sees: every native inventory document reads
  `observation.settlement: "unsettled"`. A call in flight at stop may still
  be unrecorded; absence of use is claimed only through `watched_no_use`
  intervals ending at the last clean read before stop.
- Kernels/conditions: all native runs (by design: no settled verdict is published).
- Disclosure: `observation.settlement`, `observation.retirement`,
  coverage `until_ns`.
- Workaround: none; positives are monotonic `NOEXIST` inserts, so the risk
  is only a missed late positive.
- Planned: stays `unsettled` unless the owner asks for a settled verdict
  (then bundled with the C7 BPF change).

### Watch demotion is global and sticky (DR-40)

- What the user sees: any native identity/pair/usage evidence counter rise
  demotes every `watched_no_use` interval reaching past the last clean read
  to `unknown`/`loss`, including already-ended intervals (retired callers,
  unloaded modules), because the failure cannot be localized per edge.
  System-scope lifecycle loss is sticky: no watch starts again in that
  capture.
- Kernels/conditions: all native runs with loss.
- Disclosure: `usage coverage health regression` gap, `native capture
  lifecycle evidence lost` gap, coverage `unknown`/`loss`.
- Workaround: none; the loss stays explicit with its demotion rate.
- Planned: v0.3.0 (measure demotion frequency in 30-min churn; localize per
  provider/scope or accept and document).

### Unbound witnesses for fast CLI callers (DR-05)

- What the user sees: sub-second CLI callers (100 ms at 10/s) may stay
  "used by an unidentified caller image": their `CALLER_USE` rows are
  module-level `unbound_use`, never a caller edge. The concise summary
  counts them instead: `unidentified callers: at least N calls from M
  caller processes not fully identified (exited or never scanned)`, with
  `modules[].unbound_use.images` per module and
  `observation.native_witnesses.unbound_images` run-wide in JSON
  (`images_saturated` / `unbound_images_saturated` mark lower bounds).
  Each image also lists its historical host pid
  (`modules[].unbound_use.pids`, up to five on the concise line):
  never the process now holding that number, and never re-read
  through `/proc` for the numbers themselves. Each image's
  executable is named beside it (`modules[].unbound_use.executables`,
  grouped with call counts on the concise `unidentified executables`
  line): the EXEC-joined kernel `(dev, ino)` resolved to a path
  through a live `/proc/<pid>/exe` (generation-checked), the scan's
  admitted-caller identities, or the system binary index. An image
  whose EXEC never arrived reads why: `exec_record_lost` (counted)
  under lifecycle loss, `no_exec_record` when the exec predates the
  capture or the ticket was unavailable (PID scope stamps none; a
  fork child that never exec'd has no EXEC record of its own; a
  process that exec'd before the capture, called during it, and
  exited before the first scan pass leaves no record and no loss —
  the known gap), `exe_unavailable` when the kernel read failed, or
  `path_unknown` (deleted file, container overlay, or a binary
  outside the system index). On an overlay whose layers lie in several
  btrfs subvolumes, two programs can have one `(dev, ino)`; if only one
  of them is found, the other's calls can get its name. The hints of
  `--track-short-lived` have the same limit, on plain btrfs too. A re-exec
  keeps its ticket with the
  latest EXEC winning the pair. An exec-chain image that was never admitted
  (a thread exec inside one pass) likewise binds nothing: the
  retired caller's edge reads `unknown`/`use_before_admission` and
  the use is disclosed only via `unbound_use` (see the next entry).
- Kernels/conditions: P4/P5-style exec chains and short-lived callers.
- Disclosure: `modules[].unbound_use` (rows/reasons/entries plus
  `images`/`images_saturated`),
  `observation.native_witnesses` (rows/bound/unbound/pending,
  `unbound_reasons`, `unbound_images`/`unbound_images_saturated`,
  `identity_unavailable`/`identity_budget_exhausted`), and the `used
  by an unidentified caller image` / `native witness without mapping
  evidence` / `without a module` / `rows failed validation` gaps.
  Zero false joins is the hard bar and holds. Caller images that
  never got an identity are missing from the image counts: a nonzero
  `identity_unavailable` (with `identity_budget_exhausted` when the
  ticket budget spent itself) is disclosed on its own concise line.
- Workaround: long-lived callers (≥2 passes).
- Planned: v0.3.0 (measure unbound ratio per cell after C5; I2c exact-image
  iterator or a documented boundary; D6 rule-3 relaxation only if
  `before_admission` ≥20% with zero false joins on P5).

### Departed native EXEC evidence is pruned after three minutes (0.7.2)

- What the user sees: once a process is proven gone (reaped, or a zombie;
  only `kill(pid, 0) == ESRCH` or a reaped generation counts, never an
  unreadable `/proc`), the capture releases its remembered EXEC instant,
  image-cookie sequences and stashed EXEC identity after 180 s. Rows
  still pending keep their tgid and image sequence, live processes keep
  theirs, and hard caps are unchanged. Retained (retired) caller
  incarnations are protected: their exec instants and competing image
  sequences stay as decision vetoes for as long as the caller row is
  retained, so a late row still reads `exec_after_admission` instead of
  re-binding through the post-exit fallback. The prune runs at classic
  catalog passes and at cgroup transaction completions.
- Degraded attribution is named: an image whose stashed EXEC was pruned
  reads `exec_record_lost` for a late row (the observer had the record
  and discarded it), never `no_exec_record`. Past 65,536 pruned-EXEC
  tombstones the domain latches EXEC loss (any still-unjoined image
  there reads lost) and `budgets.native_departed.exec_prune_overflow`
  counts every discarded tombstone once; the tombstone bound is never
  lowered.
- Kernel binder worst case (disclosed, not lowered): per domain, at most
  one exec instant per live tgid (16,384), and at most 65,536 remembered
  image cookies. With the 180 s grace a sustained, very high exec rate
  can fill the 65,536-cookie bound (~20 MiB worst case per domain) for
  as long as the domain lives; the cap and grace are unchanged.
- Caller, incarnation and pair state stays bounded: a proven-exited
  caller row is retired only after a published presentation rendered it,
  into the `budgets.callers.retired` aggregate; rows that carried
  attributed calls fold their edges and instances into the
  per-module `modules[].departed_use` aggregate first (counts
  summed, function/rv breakdowns unioned, folded callers
  named up to the shared identity bounds), counted in
  `budgets.callers.retired_with_calls`, so churn alone never fills the
  4096-caller budget. Gaps keep naming folded callers by label, and
  live pair targets drop into the Dropped machinery with their staged
  absolute. A row still referenced by pending work, an owner, a
  handoff, a pending binder row or the capture target keeps its facts
  until that consumer releases it. The fold drops display-only launcher
  chains, app hints and
  metadata snapshots (only the metadata status survives per folded
  identity) and coverage unknown-reason details (their gaps keep
  them); per-module caller counts may name one multi-module caller
  twice while budgets count each caller once. Semantic-lane custody
  (`admission_images`) and Joint-terminal counts for callers folded
  before the lane seated are the remaining plain-count memory costs, not
  the caller budget: past 4096 lifetime histories plain-count joins refuse
  with `Capacity` while the caller budget survives via the fold. Retired
  caller IDs stay refused as bounded contiguous ID ranges (caller IDs are
  never reused), so late mapping evidence can never invent a caller with
  no row: it is refused and counted in `budgets.callers.late_refused`,
  while the memory cost is one range per gap between retained callers,
  not one entry per retired row. A per-pid incarnation counter is kept
  only while any retained caller row holds that pid, so the once-per-ever
  pid map is bounded by the caller budget too. Dropped witness-pair
  targets older than the grace move their exact base into a bounded
  revival tombstone and the exact per-class aggregate, so `pair_targets`
  stays bounded without double-counting a late revival. Past 65,536
  tombstones a gone-task tombstone evicts first so the incoming row
  keeps its exact tombstone; otherwise the row is folded into the same
  aggregate and counted once in `budgets.native_departed.pair_prune_overflow`:
  no base is forgotten silently and the map does not grow. A revival past
  a remembered fold files a disclosed gap over the window past the folded
  base (the gap amount excludes the base the class aggregate already
  holds) and rebases past the current absolute instead of re-crediting;
  remembered folds past their own bound drop the oldest fold in the
  visited window with a counted `pair_fold_memory_overflow` naming the
  limit, and each dropped live fold latches its exact evicted pair:
  only that pair's own revival-shaped staging with no fold memory
  files the same gap over the outer-bound window instead of
  re-crediting, then consumes the latch so later growth stages. Past
  the prune bound a second exact tier covers further evictions the
  same way; past both tiers the class is poisoned instead, so every
  revival-shaped first staging there gaps without consuming and
  uncertain pre-loss calls can never become positive attribution.
  The poison set grows one entry per distinct evicted class past
  both tiers; its keyspace is domains times attach objects
  (at most 131072 per `--max-endpoints`), with no tight
  cross-product bound since native domains mint unbounded, so the
  census models the single-domain worst case.
  Room for a pass's folds is pre-evicted once per pass with a single
  window of probes; the due loop then only inserts. Both victim
  sweeps rotate oldest-first with a resume cursor, like the age drain,
  so a sweep that cannot finish in one pass resumes instead of
  re-scanning its head. Tombstones past the keep window
  (two prune graces past pruning)
  drain by age on the same pass with the same counting, so the tombstone map
  stays flat under churn instead of living until domain stop. `pair_dropped_rows`
  and `pair_dropped_base` publish the exact aggregate. Every other
  per-pid or per-image structure is hard-capped and its saturation is
  published: the run-wide unidentified caller-image set (16,384;
  `unbound_images_saturated` with `unidentified_pids_dropped`), the
  per-module image sets (4,096; `images_saturated` with `pids_dropped`),
  and the enumeration memory (65,536 tasks, with the documented
  stop-time over-report when a live task is evicted). Per-pass folding
  keeps the run-wide structures flat well below those caps instead:
  unbound images fold past a 512-image window into exact per-exe
  aggregates, enumeration memory keeps the latest pass, and pair
  tombstones drain by age — all with exact totals and the caps as
  backstops — so no per-ever structure grows without a bound.

### Leader-exit and exec-chain callers under `--system` stay unattributed (DR-05)

- 2026-10-26 cold admission (qualified at the discovery seams, with a
  live cell): an already-zombie thread-group leader with exactly one
  live survivor admits as a caller with the survivor-served image and
  the leader birth — including a group first met after its leader
  died — and both identity backends then attribute its held mappings
  exactly like the warm path. Two or more live survivors are refused
  (admission names the ambiguity; a live scan reports such a group
  like an exited one); a fully dead group keeps the generic gone
  refusal. Cold callers make no native-use claim (they stay unproven
  for native binding).
- Development checkpoint: discovery can classify a zombie-leader group as
  exited even while a surviving thread runs, and omit that group from its
  membership result. An absent group does not
  prove that its provider use or surviving threads have ended. Complete
  live-group inventory is not supported by this checkpoint.
- What the user sees: a process whose thread-group leader has exited while
  other threads keep running (a zombie leader), and that was left with
  two or more running threads, is still not admitted as a caller: it has no
  `callers[]` record and no edge, and its provider use appears at most as
  module-level `modules[].unbound_use` (only when another process got the
  provider attached, with the `used by an unidentified caller image` gap);
  otherwise only the `process view` gap marks the omission. An exec chain whose images
  exec within one pass likewise binds no image: its rows are unbound as
  `exec_after_admission`, `no_live_caller` or `before_admission`, and the
  retired callers' edges read `unknown`/`use_before_admission`.
  A caller that execs into a different binary while a pass collects can
  bind no image for the rest of the capture: its native calls survive
  only as module-level `exec_after_admission`.
- Kernels/conditions: all; `--system` scope (for `--pid`
  see DR-C3-2).
- Disclosure: the pid-less `process view` gap ("a process in scope could
  not be retained or scanned before it changed"), `modules[].unbound_use`
  (`rows`, `reasons`, `images`, `pids`), `observation.native_witnesses`
  (`unbound_reasons`, `unbound_images`), and the per-pass `unbound_rows`
  of the event stream. The gap names no pid; `pids` lists historical
  host pids only (never the live holder, never re-read). No watch or
  positive claim is made for these processes.
- Workaround: none for complete caller coverage. Module-level observations
  describe captured rows; they do not establish coverage of an omitted group.
- Future work: live-capture enumeration of never-before-seen zombie
  leaders; outside this intermediate checkpoint.

### Overlay xino/copy-up identity divergences (D-C7-2/D-C7-3)

- What the user sees: provider files reached through an overlay merge
  can attribute differently depending on the kernel and on whether a
  file was copied up (the first write through the merge copies the
  lower file to the upper layer). Before 6.8 the two files get different
  numbers, from 6.8 on the merge shows the same number for both
  (D-C7-3). A process that loaded the provider before the copy-up keeps
  running the original lower file; its calls are never attributed to the
  copied-up file. Two mounts over one lower file (two containers of one
  image, D-C7-2) are one module when the kernel answers that they are
  one file; with `--identity-backend userspace` there is no such answer, and
  neither side joins. A provider file reached through overlayfs (or an
  unproven filesystem) at the same key requires the kernel
  original-file witness before its row joins, one query per file:
  the kernel proves the association or the row is unknown with the
  `original_file_unproven` gap — never a join to the fresh file on
  a proven-another-file verdict, on either identity backend, and
  the deep-scan row takes no userspace `(dev, ino)` fallback.
  `inventory --cgroup` asks the kernel about at most 64 mappings in
  one pass, for at most about half a second, and the others wait for
  the next pass. Until then the row is published with the named gap
  (PARTIAL coverage, no proof claimed) and its keys are missing, so
  in a cgroup with many programs the key rows can begin some passes
  later. Answers are kept and asked again in turn; a
  proven-another-file verdict still never joins. A
  proven-another-file row's original edge reads `ended`, its later
  calls are not counted, and no new-module edge is emitted; a
  process that maps the upper copy is still attributed exactly. The
  sweep carries the same no-fallback rule: an overlay key (overlayfs
  or an unproven filesystem) never takes the userspace `(dev, ino)`
  fallback anywhere in the sweep ladder. A below-threshold batch still
  runs the kernel for overlay keys, and an unavailable kernel run
  yields the named `overlay_kernel_unavailable` maps-attribution loss
  — never an edge. An overlay key in a batch forces the kernel run
  for the whole batch: non-overlay requests there take kernel proofs
  instead of the below-threshold userspace path (identical only in
  batches with no overlay key) and spend the pass's 3-attempt budget.
  In `inventory --system` with the kernel identity backend, a watched
  overlay provider (attach-set exclusion, for example a provider
  inside a container) proves through a private witness session with no
  exclusions, one query per watched (pid, key) under a per-pass budget
  of 8 queries on kernel-route passes; each pass starts past the
  queries the previous pass spent, so with more than 8 refused callers
  every pass proves a different 8 and each caller alternates between
  joined and the named loss. Passes with no kernel route at all (auto
  fell back: a nested observer's numbering mismatch, missing BTF) prove
  every refused overlay candidate through the same private session under
  a per-pass budget of 1024 queries, rotating past them exactly like the
  kernel-pass window, so turn-taking starts past 1024 there. Single-shot
  sweeps (`inspect --system` and inventory collection, which run no
  kernel run at all) prove through the same witness under the 1024
  budget. A same-file verdict joins, anything else (another file,
  failure, budget exhaustion) keeps the named loss, never a userspace
  join. While a caller waits for its turn, its edge reads uncertain
  and its in-flight operations end as unknown. The witness also
  covers refused overlay ranges from unproven requests in an ordinary
  kernel batch: callers the run never visited, demoted duplicates,
  and zombie batches. A pass whose anchors never installed because
  every anchor is watched takes the same witness route with no sweep
  kernel run. The remaining sweep paths keep the named loss with no
  witness query: a segment after the pass's third kernel run or
  another run failure (sticky, deadline, stream, headroom), an oversized single caller
  (which reads its ranges and then refuses), file-descriptor pressure
  (every pid takes the immediate path, which reads and then refuses,
  including its idle promotions), a failed kernel expectation or
  anchor install that is not capture-excluded, a failed kernel
  session setup (creation error or setup file-descriptor shortage,
  which stays failed so every later pass takes the plain userspace
  path), and the explicit userspace identity backend (which never
  reaches the witness). The pure-userspace sweep reads the ranges and
  then refuses the join; the kernel ladder refuses without reading
  them, except the oversized, cgroup, immediate and failed-install
  paths which read and then refuse (still never an edge).
  One verdict covers the file: the deep-scan witness proves the first
  witness-requiring caller range, and a same-file verdict joins every
  range of the group. A process that maps one provider both before and
  after a copy-up (mappings on both sides of the boundary) would join
  its stale ranges with the fresh ones; per-range proving would
  exhaust the per-scan budget on honest multi-range joins, so the
  packet keeps one query per file and discloses this corner; the
  witness runs at most 8 queries per process scan; past the budget
  further provider files are unknown with the same gap, while files
  that prove not to be providers never spend witness work. The sweep
  witness instead requires every refused range of the key to prove the
  held file from its one confirmation: one another-file range refuses
  the whole key, one unproven range fails it closed (no extra query).
  With xino off,
  equal real file numbers on distinct layers collide on the overlay
  device on 6.8+ (a named mismatch, never an edge), while before 6.8
  each layer keeps its real device in the key so there is no
  collision; with xino off after a copy-up the userspace edge follows
  what the filesystem reports because file numbers there are
  non-persistent.
- Kernels/conditions: overlayfs merges with xino on, off, or
  same-filesystem layers. Measured on 6.1.188 and 6.6.157 (lane A)
  and on 7.0 (lane B: host, plus a 7.0.14 guest run); other 6.8+
  kernels (6.8.0-142, 6.12.111, 7.2.6) have not run these cells.
  Same-layer layouts behave like xino on: that avoids only the
  xino-off collision, not the copy-up false edge. An overlay row is
  only claimed when the stat-based xino check agrees with the
  requested mode (never mountinfo).
- Disclosure: a refused join surfaces as an `identity_mismatch` loss.
  A stale copy-up mapping surfaces as an `original_file_unproven` gap
  under the provider path, with one of four fixed causes (the witness
  proved another file, the witness query budget was exhausted, the
  witness was unavailable, the anchor binding failed). The unavailable
  cause appends the failed stage in plain words after the fixed
  `original_file_unproven: kernel witness unavailable` prefix. A swept overlay
  caller with no covering kernel proof surfaces as the bare
  `overlay_kernel_unavailable` maps-attribution loss (`inventory
  --system` with the kernel identity backend first tries the private
  witness session, 8 queries per kernel-route pass and 1024 per
  no-route pass; exhaustion keeps the same loss); only the deep-scan
  gap carries the failed stage, and a failed sweep query's stage is
  visible only in the `P11SCOPE_STAGE_TIMINGS=1` stderr line.
- Workaround: restart processes that loaded a provider before the file
  changed inside the container (for example by chmod, touch or an
  in-place write) to get exact attribution for their later calls.
  `--identity-backend kernel` does not help here. Same-filesystem
  layer layouts avoid only the xino-off collision.
- Status: the copy-up stale join shipped fixed in v0.6.0 (kernel proof
  or the named gap), and the sweep refuses its userspace fallback for
  overlay keys (kernel proof, witness, or the named loss). The
  xino-off collision and the pre-6.8 lane-A splits above remain
  disclosed limits.

### Pre-admission use voids the watch (R-C51-1)

- What the user sees: a `CALLER_USE` row refused as `before_admission`
  (or otherwise unmatched) whose pid equals a watched caller's pid makes
  that watch `Unknown`, reason `use_before_admission`, for the life of the
  watch. The kernel records only the first use per (image, module), so a
  later use leaves no row.
- Kernels/conditions: any native run where use precedes admission (the
  real-world case); fail-safe by pid (an earlier holder of the same pid
  also downgrades; documented).
- Disclosure: coverage `unknown`, reason `use_before_admission`, the
  `native pre-admission rows past their bound` gap past 4,096 held pairs,
  and `budgets.native_preadmission` (`limit`, `occupied`, `refused`,
  `pruned`).
- Workaround: none; relaxing the admission rule is not allowed.
- Planned: v0.3.0 (DR-C51-PREADMIT: upgrade to `Witnessed` when proven
  same-incarnation by cookie/start_time).

### Live `quiet` no longer lags a first use (DR-LIVE-LABEL-LAG fixed)

- What the user sees: on the dashboard and in mid-run `edge_observed`
  records, an edge whose caller has a read-but-undecided first use of
  the module no longer reads `capture armed | activity quiet | entries 0`
  while the row waits (fixed in v0.3.0). It reads
  `capture coverage lost | activity unknown | entries ?` with
  `entries.coverage` `unknown`/`pending_first_use` until the row binds
  (then `witnessed`) or unbinds (then the unbound reason); the watch's
  proven-clean instant is not extended over the undecided row either. A
  witness row still binds only after a lifecycle drain and a health read
  that both started after the row was read, i.e. at the next pass.
- Kernels/conditions: every native run; first use of each (image,
  module) pair.
- Disclosure: `observation.native_witnesses.pending`; the `-o` snapshot
  and the stream's final sweep are exact (no pending row survives stop).
- Workaround: none needed; the live read is honest now.
- Planned: done.

### Gap retention is first-8192-wins (DR-41)

- What the user sees: on busy hosts (ambient ~1,470 gaps observed),
  first-8192-wins ascending-pid retention starves later pids' gaps; user
  workload gaps are suppressed and counted only.
- Kernels/conditions: busy hosts with many gaps.
- Disclosure: `gaps_suppressed`, `budgets.retained_history`.
- Workaround: raise `--max-gaps` (1–65,536; default 8,192).
- Planned: v0.3.0 (per-pid/per-subject fair retention; busy-host cell must
  retain owned gaps).

### A persistently failing inventory pass degrades per pass or per process (v0.7.0)

- What the user sees: one failing inventory pass no longer aborts the
  capture: the pass's delta is dropped, the earlier committed
  plan/pins/modules stay, and one `live inventory pass` gap names the
  first dropped pass (`pass N dropped: <error>`). The capture carries
  exactly one such gap however many passes drop; later drops are
  counted internally for diagnostics and do not change it. The gap
  stays for the rest of the capture, even after later passes succeed.
- Retry and escalation: the first two consecutive dropped ticks keep
  their serviced refresh requests queued for retry. From the third
  consecutive dropped tick on, every serviced request in that tick that
  did not itself fail completes without being applied (already-failed
  ones stay queued for retry), including requests for unrelated
  processes, so later ticks can serve other work. Those processes
  refresh again only on their next loader event, poll or reconcile
  pass. A tick that completes without dropping resets the count;
  dropped batch-tail publications do not count toward it.
- Kernels/conditions: all kernels; any capture whose tick candidate,
  apply or batch-tail merge fails. Transient faults recover on the next
  tick.
- Disclosure: the `live inventory pass` gap (concise/`-v` via the
  existing gap rendering; capture JSON projects it as
  `discovery subject` / `discovery unavailable`) and `PARTIAL` coverage
  for the rest of the capture.
- One broken process: when a not-yet-admitted process's own data breaks
  the pass, that process alone is held back from admission and the pass
  commits everything else, so other processes keep being admitted and
  observed. Each newcomer of the failing pass is tried alone, charged to
  the pass time budget (at least one try per pass); newcomers not tried
  in time wait under the usual pending-newcomer gap and are tried on a
  later pass. The hold carries one named gap (`live process admission`,
  projected as `discovery subject` / `discovery unavailable`), is counted
  internally, keeps `PARTIAL` coverage (never reported complete) and is
  retried after 8 passes, doubling per repeat up to 512. It ends when the
  process exits, execs, or its pid is reused by another process. Exits
  and reuse are acted on only after a process walk that read every scope
  member (below or above the view cap); a walk with skipped members
  keeps the hold and its delay. An exec record for the pid clears the
  hold even when it reports an earlier exec, so such a process may be
  retried before its delay ends.
- Calls while held: the held process's provider modules are not
  discovered or attached through it, so calls through providers that
  only it maps are not observed. If it calls into a provider already
  attached for another process, the kernel filter (by pid or cgroup
  scope, not by admitted process) may still deliver those calls; how
  they are attributed was not checked.
- Evidence checker: the release evidence checker's proxy-capacity check
  treats `discovery subject` / `discovery unavailable` as an ambient
  race, so that check alone does not fail a capture with a held
  process; the capture's coverage is still `PARTIAL`.
- Not isolated: a failure caused by already-admitted processes, by
  several newcomers only in combination, by the apply step rather than
  the candidate, or by committed-state corruption still drops whole
  passes as above while the cause persists; admission resumes once it
  is gone (for example when the breaking process exits). The capture
  still runs to its report with the one gap and the last committed
  state.
- Workaround: none needed for transient faults; restart the capture
  after a persistent failure.
- Planned: none for the isolated case (this is the intended per-process
  degradation); the non-isolated cases have no fix planned yet.

### PID-scope coverage after leader exit or exec stays Unknown (DR-C3-2)

- What the user sees: after a `--pid` target's leader exits or execs, there
  is no re-attach to the new leader/image; the kernel probe shows
  `OneProcess` stops firing after leader exit on 5.15, 6.8 and 7.0
  (Multi entries on 6.12+/7.x keep firing, but custody reads
  `PidUnproven` either way).
- Kernels/conditions: `--pid` with exec/leader-exit.
- Disclosure: `native capture scope custody unproven` gap, watches ended at
  min(custody instant, last clean read), coverage `unknown`.
- Workaround: restart the capture on the new pid.
- Planned: v0.3.0 (C5/C5b re-attach policy or a documented boundary).

### `inventory --pid` leaves a one-shot caller's use unattributed

- What the user sees: a one-shot `pkcs11-tool --sign` (or any caller that
  uses and exits between two ~1 Hz inventory passes) shows its edge with
  no entries (`entries.count=0`, coverage `use_before_admission`,
  `mechanisms=null`) while the module carries the folded calls as
  `unbound_use` with reason `no_live_caller`. The same flow under
  `profile --pid` binds (the identical 7-call sign shows `C_Sign` there).
- Kernels/conditions: all kernels; `--pid` with a caller that exits before
  the next witness drain. Reproduced with and without an exec during
  capture and with and without a manifest (SoftHSM stable shape:
  1 caller retired `exited`, 1 edge, `unbound_use.entries=7`).
- Disclosure: `modules[].unbound_use` (`rows`, `reasons`, `entries`),
  `observation.native_witnesses` (`rows`/`bound`/`unbound`), the edge's
  `use_before_admission` coverage, and the `used by an unidentified
  caller image` gap. No false join is made: the use stays module-level.
- Workaround: none; one-shot uses stay folded to the module as
  unattributed use.
- Planned: bind PID-scope rows to the retained scope incarnation when the
  kernel pid filter proves the generation, or cache the ticket while the
  caller lives. Either needs a design that keeps pid-reuse safety
  (a pid number alone never selects the exited generation).

### Per-call overhead on attested endpoints unmeasured (DR-12)

- What the user sees: double probe cost on attested endpoints plus the
  uretprobe hazard for the Detailed subset is unmeasured in v0.2.0.
- Kernels/conditions: attested providers under Detailed capture.
- Disclosure: none yet; M2 moves to v0.3.0.
- Workaround: `metrics` mode for the lowest overhead.
- Planned: v0.3.0 (C5 R5 `bench-overhead.sh` with and without the double
  probe; C6).

### Final inventory stdout can be incomplete after backpressure or cancellation (C5.3 F7)

- What the user sees: final inventory JSON/text continues while stdout
  accepts bytes, even when the complete document takes more than five
  seconds. Five seconds without a positive write fails stdout; a reader
  pausing at least that long can receive only a prefix and lose the suffix.
  A second SIGINT/SIGTERM/SIGHUP cancels final stdout. The first one never
  does, also when it comes after a duration/key stop. Incomplete output
  gives exit 1. Dashboard text has no final stdout document.
- Kernels/conditions: ordinary Linux pipe/FIFO and TTY/PTY backpressure
  waits. Regular-file/block-device or arbitrary driver writes already in
  the kernel, event sync, atomic report publication, scheduling and
  unsettled native detach have no new wall-clock guarantee. Dashboard may
  separately spend its existing bounded restore/notices budgets.
- Disclosure: best-effort bounded stderr names no progress, cancellation
  or I/O failure and exact locally accepted/total/remaining bytes. A
  stopped stderr can hide the notice; exit 1 remains. Accepted bytes do not
  prove consumer parsing, screen display or durability. A successfully
  committed `-o` report and a sync-confirmed event stream remain available;
  a failure of either sink means its respective guarantee does not hold.
- Workaround: request independent `-o` output and keep stdout's reader
  progressing. A truncated JSON prefix cannot be repaired by the unwritten
  suffix. Dashboard restores saved termios before JSON, but a permanently
  stopped screen may still need `reset` after output resumes; deliberate
  stdout cancellation gives screen-restore retry zero wait budget.

### Returned event-log errors preserve independent reports (C5.4 I-4, fixed)

After the initial `started` record, a returned event-log error retires that
writer and observation continues to its ordinary stop. Inventory attempts
the independent atomic `-o` report and final stdout, identifies each failed
sink, and exits nonzero. The event file may contain a partial record; no
replacement `ended` is invented. An `ended` record may be visible after its
subsequent sync failed, so the record alone does not confirm durable
completion. Event creation and the initial `started` write remain fail-fast.
This fixes returned errors only; stalled final stdout remains limited as
described above.

### Slow stdout can truncate a live trace stream

When stdout is a slow pipe, trace output that cannot be delivered within
the bounded wait is dropped and counted as dropped bytes
(`scheduling.sink_dropped_bytes`), which can cut the last stdout line;
the report then reads PARTIAL. The `-o` file is always complete: every
line is written to it, and a file write failure is an error rather than
a silent drop.

### Runtime-built function tables need publication evidence or a manifest

- What the user sees: automatic discovery finds no table in the
  provider's file-backed data, attaches 0 probes, and reports
  `discovery skipped <path> — no function table was found in its
  file-backed data; ...`. A table stored only in runtime allocation is
  outside the file-data scan's reach. A getter return observed after its
  watch attaches can supply the table; earlier returns are not replayed.
  SoftHSM 2.6.1 on Ubuntu keeps its table in the file and needs no manifest.
- Kernels/conditions: all kernels; any provider that builds its
  function table at run time instead of keeping it in the file. A constant
  table that the linker put beside the code (a program with a fixed address,
  linked with `-z noseparate-code`) is found.
- Disclosure: the `discovery skipped` line above, which ends with the
  `p11scope-discover` command that observes the provider, and the
  0-probe attach count.
- A manifest built with the offline helper (`p11scope-discover
  --module <path> -o manifest.json`) and passed as `--manifest
  manifest.json` on the capture command supplies validated targets to
  Detailed captures, inventory's ordinary count plan and
  its optional S1 lane. Count inputs must match a provider mapped in the
  selected scope and pass identity/ABI checks before shared admission; they
  do not grant object or interface-selection authority.
- Planned: automatic discovery of run-time-built tables is planned for
  a later version.

### Getter-only manifests count tables read at run time

- What the user sees: with a getter-only manifest (or any manifest that
  names getters)
  ([usage](usage.md#getter-only-manifests-providers-linked-into-a-program)),
  a program that embeds its provider gets per-function counts shown
  under standard-layout names marked not proven, but the report stays
  `PARTIAL`:
  - observation names `unprotected_live_windows` ("calls made while
    probes were being attached may be missing"): a table found only
    through its getter attaches after the getter returned it, and no
    pause covers a getter return, so calls in that moment can be missed
    (a program that fetches such a table and calls it at once loses
    those first calls). The cause is named in every such capture, also
    when the memory scan already held the table;
  - attribution is withheld (`semantic_unverified_slots`): the names
    follow the standard table layout, which a getter-only manifest does
    not prove, so nothing is decoded (no mechanisms, no arguments), and
    the report is `PARTIAL` when such a function with arguments was
    called; a
    `C_GetInterface` table
    adds `function list counted without names` for its interface
    selection;
  - the manifest's program object (`module_path`) is also memory-scanned
    for file-backed function tables, the same search `--module <program>`
    runs, without narrowing the scan; a table found there is attached at
    start and counted, also for a process that fetched it before the
    capture. The observer resolves `module_path` in its own mount
    namespace: a program visible only inside a target's own mount
    namespace (a container image path) is not scanned at start, and
    only its getter hooks count it;
  - the getters attach in the capture's initial and refresh passes; a
    getter object a tracked process loads later (a library) is scanned
    at its loader hit and gets its getters in the next tick's getter
    pass, also on a tick with nothing else to refresh;
  - under `--system` or a cgroup scope, a dynamically linked program
    that owns no other provider gets its getters at its next scan, once
    its loader is armed; calls before then fall in the named window;
  - a getter that returns a table outside the program's file data
    (heap or anonymous memory) is refused with a named gap;
  - a process that fetched its table before the capture started is
    counted through the scanned table when the table lives in the
    program's file data. When the scan finds no table there (a table
    built at run time) and the process never calls a hooked getter while
    watched, its table calls are not counted and the report names it at
    its exit or at capture end ("a process running before the capture
    never called its hooked manifest getter"); start the capture first.
    A process that selected its `C_GetInterface` interface before the
    capture leaves that selection unknown (`interface_selection`);
  - a getter return the observer drains after its process already
    exited cannot be attributed to it: a program that exits within a
    moment of its `C_GetInterface` call reads `interface_selection`;
  - under `--system` or a cgroup scope, when the program exits its
    scanned table's probes retire while its getter probes stay for later
    processes; they share one attach group, so the getter probes are
    reattached and the report names that short reattach window
    (`multi_rebuild_gaps`, "static probes detached and exact pairs
    reattached"), although nothing ran in it;
  - `inventory --manifest` refuses a manifest that names getters
    (inventory never hooks a getter);
  - under `metrics`, a `C_GetInterface` getter is not hooked (a named
    gap); calls reached only through its table are not counted;
  - a getter record still queued when its process exits is a named loss.
- Kernels/conditions: all kernels; programs `p11scope-discover` cannot
  load, mainly ones with a statically linked provider.
- Disclosure: the observation and attribution causes above, in text and
  JSON.
- Workaround: none; tables complete in file data attach at start
  with no window, while tables only a getter can read keep the named
  getter loss.

### Default `run` learns short-lived members' tables, names-first

- What the user sees: a default `run` (no manifest) over short-lived
  descendants that map a getter-only provider (hidden table symbols,
  nothing to pre-arm) learns the transient members' decoded tables
  as run inputs, so later mappers' table calls are counted without
  waiting for frame admission. The per-function counts carry standard-layout
  names from two evidences: getter-only tables stay names-only and unproven
  (attribution withheld via `semantic_unverified_slots`, never decoded), while
  file-scanned learned tables with interface-linkage standard-layout evidence
  are semantic-authorized under the standard-layout scan policy and may decode
  their mechanism arguments (mechanism types are approved v3 data; values
  outside the registered registry count only, never publish). The report stays
  `PARTIAL`:
  calls made before the tables attached stay missing inside the
  module's disclosed `late_discovery`/`mapped_unattached` window,
  and departed unadmitted members still count `pid_descendant_gaps`.
  A member mapped for less than about a hundred milliseconds can
  still leave nothing to scan, and a provider whose tables the scan
  cannot decode stays getter-only; both keep their existing named
  gaps.
- Kernels/conditions: all kernels; short-lived descendants under
  `run --pause never`, and under the other policies when the first-map
  stop object is refused by the kernel.
- Disclosure: the windows and gap counts above, in text and JSON;
  the learned-table store holds 32 modules beside the 32 learned
  files, and either cap refusal is named and counted
  (`learned_cap_skipped`).
- Workaround: `--prearm-module` for the provider when the very first
  mapper's calls must land too.

## Scopes (cgroup and pod)

### Some hundred programs that sign together can miss a part of their keys

- What the user sees: with `inventory --key-operations`, up to 40 programs
  that begin to sign together have all signatures under their keys. With 200
  programs each still has a key row, but for some a part of the signatures is
  counted without a key, because the time to confirm all of them ran out.
- Kernels/conditions: all; the number depends on the speed of the machine.
- Disclosure: `calls missing from the key operations` and `calls counted
  without key details` give the number of calls and the reason.
- Workaround: none.

### `inventory --cgroup` finds new libraries later in a cgroup of more than 128 programs (DR-03)

- What the user sees: one pass takes at most 128 processes of the cgroup, so
  the passes take turns. A library that a program loads during the capture is
  found when its turn comes, and key tracking begins only after every program
  was listed once and some passes more. Every pass asks for all known
  programs whether they are still in the cgroup.
  A program that ends or is moved while a pass looks at it, such as a health
  check, costs only itself: the calls of a program that was gone before a pass
  had finished with it may be missing. The key histories of all programs can
  still start anew at that moment ([KI-65](#ki-65)). A program that was moved to another
  place inside the cgroup keeps its calls, but its keys may be missing from
  then on. A cgroup inside that is removed while a pass reads it costs only
  itself too: a program that was only there may be missing. So does a program
  that replaces itself with another one (`exec`); a pass that begins later
  looks at it anew, and its calls until then may be missing or without a key.
  A changed time of the program file (`touch`) costs that program the same,
  under a name of its own. A program that loads or unloads a library while it
  is read keeps what was known of it and waits for the next pass; one that
  every pass meets so is named with the library. Seldom, when a library goes
  between two passes and its tables were half read, the pass still fails for
  all. A program that goes on with
  several threads after its main thread has ended is not read, see below. When
  the watched cgroup itself is removed, the report says so; another one with
  the same name is not watched. A pass over a
  cgroup with some thousand groups inside has no room left to ask for all
  programs: it proves nothing, the keys end, and calls until a later pass
  show no key.
- Kernels/conditions: all.
- Disclosure: a gap names the size of the cgroup and how far the first round
  of passes is; `cgroup programs that went away` counts the programs that
  ended, were moved or replaced themselves, that go on without their main
  thread or whose file was touched, and the cgroups that were removed, while a
  pass looked at them; a gap with the process and the library names a program
  that kept loading libraries; `cgroup scope transaction incomplete` names a
  pass that failed; and a gap counts the calls without a proven provider load.
- Workaround: none.

### `inventory --cgroup`: a program that goes on after its main thread has ended shows no keys, and with several threads it is not observed

- What the user sees: a daemon can end its main thread (`pthread_exit` in
  `main`) and work on in others. The kernel then shows its memory and its file
  only through those. With one other thread p11scope reads the program through
  it and counts its calls, but its keys end when the main thread does. With
  several it does not choose, leaves the program out and goes on with all
  others; calls it makes may be missing. The keys of the others can go on in a
  new row, and the passes come less often while such a program runs.
- Kernels/conditions: all.
- Disclosure: `cgroup programs that went away` says how many such programs
  could not be read; `calls without a proven provider load` names one whose
  calls are counted without a key.
- Workaround: none.

### No per-caller cgroup/container/pod attribution (DR-04)

- What the user sees: inventory output is node-flat. Even `--system` on a
  node cannot say which pod uses a module; there is no cgroup field in
  `inventory-v1`, the caller registry, or the dashboard.
- Kernels/conditions: all, including kind/Docker and DaemonSet use.
- Disclosure: field absent (never guessed); container cells stay exact
  per-capture but unattributed.
- Workaround: none; inventory output stays node-flat.
- Planned: v0.3.0 (caller-incarnation attribute from `/proc/<pid>/cgroup`
  at admission, sanitized; pod/container mapping display-only; additive
  inventory-v1 field; kind/Docker cells vs independent ledger).

### PID namespaces: `--pid` refused, `--cgroup`/`--system` lossy (DR-30)

- What the user sees: on a node that itself runs in a PID namespace (kind,
  k3d, sysbox, observer without host PID ns), `profile`/`trace`/`run`/
  `inventory --pid` are refused with `pid-namespace-mismatch`;
  `--cgroup`/`--system` run but read `PARTIAL` with cause `pid_namespace`
  and/or `proc_namespace_mismatch`, and `inventory --system` carries a
  scope-level `pid namespace` gap. Exception: `inventory --cgroup` is
  refused for a nested observer with `pid-namespace-mismatch`;
  `inventory --system` proceeds with that scope-level gap. With no
  `/proc` entry for the observer at all, every capture except
  `inventory --system` is refused instead.
  Trace PIDs are initial-ns PIDs; inventory/`--pid` PIDs are the mounted
  `/proc` view; they agree only when `observer: initial` and
  `proc_pids: observer`.
- Kernels/conditions: nested observer, or a foreign `/proc` that still
  lists the observer (`unshare --pid` without `--mount-proc`). A `/proc`
  with no entry for the observer at all (`nsenter -m` without `-p`)
  refuses every capture except `inventory --system`.
- Disclosure: `pid_namespace` (`observer`, `kernel_pids: initial`,
  `proc_pids`), `gap_classes.observation`, `verdict_detail: concrete_gap`,
  `doctor` PID-namespace row, stderr warning.
- With `hostPID: true` on real nodes the observer runs in the initial
  PID namespace with its own `/proc`; a capture of the target's cgroup
  counts exact while discovery may miss mid-capture loads.
- Planned: v0.3.0 (C5b: startup `NSpid` depth check + host-pid normalization
  or honest refusal; namespace-aware BPF filter; normalize or label PID
  numbering across commands).

### `--cgroup` with no visible member reads like "no provider" (DR-K8S-5)

- What the user sees: without hostPID the observer resolves the pod cgroup
  but sees none of its processes; a `--cgroup` capture that finds no modules
  and cannot prove every member visible refuses with `pid-namespace-mismatch`,
  naming the container PID namespace and the hostPID remedy (exit nonzero, no
  report). A `--system` capture instead starts on the idle node and keeps
  watching: an empty run reports PARTIAL with the `pid_namespace` cause until
  providers appear, then counts them. Fixed in v0.7.0 (was: exit 0 with "no
  PKCS#11 modules discovered", not naming the cause; `--system` refused the
  same way until rc-18, when idle-node start became the behavior).
- Kernels/conditions: cgroup captures without PID visibility that find zero
  modules and prove no membership; captures that find in-namespace providers,
  and every `--system` capture, proceed with the PID-namespace warning as before.
- Disclosure: the refusal names hostPID/PID visibility; troubleshooting
  doc covers it.
- Captures without PID visibility require hostPID.

### Untested cluster shapes (DR-K8S-6, DR-K8S-7)

- What the user sees: the kind e2e is one kind node; per-node observer
  selection (`spec.nodeName`) is documented, not exercised; CRI-O and the
  cgroupfs driver are covered only by the entry script's self-test (fake
  hierarchy). Replacing `SYS_ADMIN` by `BPF`+`PERFMON` at paranoid ≤2 is
  expected to work but is unmeasured (host-global sysctl).
- Kernels/conditions: multi-node, CRI-O, cgroupfs-driver, paranoid ≤2
  clusters.
- Disclosure: `deploy/k8s/README.md` limits; `--command doctor` self-check.
- Capability: `--command doctor` reports the target-node state before capture.
- Planned: v0.3.0 (C3 container cells; vng guest cell for paranoid ≤2).

## Counting semantics

### Witness-only usage (no per-call counts) (DR-02, C7)

- What the user sees (v0.2.0): the native lane records which caller image
  used which module (`witnessed`, first at `first_ns`) or module-level use
  by an unidentified caller; it never reports per-caller entry counts or
  recency, so every unattested provider (most real providers) shows "used,
  count/recency unavailable". Since v0.3.0 (C7 C4, this branch) the native
  lane publishes per-edge entry counts: a bound row reads `counted` with a
  saturating lower-bound `count` since the pair's first record and
  `last_seen` at pass resolution, and a missing pair reads `unknown
  (uncounted)` with the `PairInsertFailure` evidence, never 0. The C5
  oracle pins the ledger contract: P1/P2 edges read `counted` (even
  unattested B) with the exact attach-side count when the feed covers
  every in-window call, and must-fail fixtures cover above-ledger,
  published-0, absent-as-0 and pre-admission-counted outputs.
- Kernels/conditions: all native runs.
- Disclosure: `entries.coverage.state` (`counted` since v0.3.0,
  `witnessed` in v0.2.0), `entries.count` with its `observation`, dashboard
  activity, and `observation.native_witnesses`. `last_seen` comes only from
  counted entries.
- Workaround: `profile` for exact function-level counts (aggregate maps
  stay exact under event loss).
- Planned: v0.3.0 (C7: V1 non-fetch atomic add in `CALLER_USE`; C4
  published, C5 oracle landed, M2 cost gate PASS — counting overhead
  immaterial on every cell with 0 count errors — DR-02 closed; see the
  per-edge counting-overhead row).

### `C_GetInterfaceList`/`C_GetInterface` export calls go uncounted (DR-51)

- What the user sees: a `profile` can read
  `gap_classes.observation.status: "exact"` while missing the app's
  `C_GetInterfaceList`/`C_GetInterface` calls through those functions'
  exported entry points: the named rows probe only the function-table
  slot targets, not the export addresses (only `C_GetFunctionList` gets
  a provisional count-only target at its export). Observed in R0: table
  endpoints 0x3b80/0x3ba0 vs exports 0x4290/0x43f0 on the fixture
  provider.
- Kernels/conditions: all; providers whose exports differ from the table
  targets.
- Disclosure: none yet — no gap is recorded for the bypassed entry
  points.
- Workaround: none in v0.2.0.
- Planned: v0.3.0 (C6 cell in C3: re-test with current
  profile/inventory; fix the label or the contract).

### Semantic summaries withheld in the scan lane (S1/C6)

- What the user sees: scan-lane edges read
  `semantics: "unknown (semantic capture withheld)"`,
  `budgets.semantic_state.status: "withheld"`, `mechanisms`/`operations`
  null. Count-only scanned slots never gain mechanism/session meaning
  without an accepted manifest.
- Kernels/conditions: all scan runs; native runs without an authorized
  semantic feed.
- Disclosure: the `unknown` reason, `unknown_edges`, `refused`, and the
  `semantic capture loss` / `same-file double-load detected` gaps where
  they apply.
- Workaround: attested semantic capture (`p11scope-discover` + `--manifest`)
  for `profile`/`trace` semantics.
- Planned: v0.3.0 (C6: semantics, churn and capacity; Task 3 Stage B for
  the live feed).

### Same-file double-load merges (DR-13)

- What the user sees: a same-file double-load (two loader mappings of one
  file, notably a `dlmopen` private-namespace double-load with distinct
  session namespaces) merges into one module record and one edge per
  caller. When scan evidence shows the double load (duplicate executable
  file-offset coverage), the edge latches to
  `unknown (same-file double-load)` with the `same-file double-load
  detected` gap and its calls establish no claim; without that evidence the
  merge carries no marking. For `dlopen` in one namespace the merge is
  correct.
- Kernels/conditions: callers with duplicate executable file-offset
  coverage.
- Disclosure: `edges[].semantics`, the named gap when detected.
- Workaround: none; the fail-closed latch stays until instance authority
  ships.
- Planned: v0.3.0 (Task 3: per-instance separation with separation +
  uncertainty regressions; F7b guard removal only through the coordinator).

## Platform

### Linux x86-64 and Multi-capable live hosts

Live capture requires a Linux x86-64 host with usable `uprobe_multi` load and
self-link capability under the current credentials, normally Linux 6.6+ or a
working backport. Capability is tested, never admitted by version. Missing
capability refuses with `live capture unavailable` or `live capture did not
start` before capture, output changes
or a user workload starts, including explicit `--attach-backend singles`.
Safe scoped Singles remains available on eligible hosts; PID Multi additionally
requires a proven kernel PID filter. Help, version, inspect, discovery, saved
report read/diff and genuine `inventory --capture scan` remain usable without
the live gate. Non-Multi live support may be reconsidered around 0.9.x; no
release commitment is made.

BTF, permissions, scope, identity/ABI and required feature checks still apply.
Release binaries are x86-64 only; AArch64 and cgroup v1 remain outside scope.

### `run` under `sudo` restores groups and home (DR-56, fixed in v0.6.0)

- What the user sees: `sudo p11scope run -- tool` starts `tool` as the
  invoking user with the invoker's supplementary groups, so HSM and
  device-group providers (opencryptoki, group-owned SoftHSM token
  directories, pcscd) keep working; `HOME`/`USER`/`LOGNAME`/`SHELL`
  come from the invoker's passwd entry and `XDG_RUNTIME_DIR` from
  `/run/user/<uid>` when that directory exists and is owned by the
  invoker. Interpreters and `/proc/self/fd` edges behave as documented.
  An account the observer cannot resolve refuses with a plain message
  before anything starts.
- Kernels/conditions: sudo launches.
- Disclosure: usage `run` safety boundary.
- Status: shipped fixed in v0.6.0. The child keeps `no_new_privs` with
  clear capabilities; `-v`/`--verbose` prints the restored identity as
  `running <cmd> as <user> (uid <uid>) (groups and home restored)`.
  The old workaround (`profile`/`trace` against an already-running target,
  or a capability-carrying observer) is no longer needed for this.

### One observer per target assumed (DR-52)

- What the user sees: concurrent observers / double attach are unaddressed;
  a DaemonSet plus an ad-hoc `profile` on one node is realistic but
  untested.
- Kernels/conditions: concurrent captures of one target.
- Disclosure: none yet.
- Workaround: none; concurrent observers stay unaddressed.
- Planned: v0.3.0 (two-observer cell; document or guard).

### Helper runs vendor code unsandboxed (DR-64)

- What the user sees: `p11scope-discover` executes provider code in its own
  unprivileged process with capabilities cleared and `no_new_privs` set.
  Elevated invocations clear supplementary groups when changing identity;
  ordinary non-root invocations may retain their non-root groups. It reads
  through a preopened `/proc/self/mem` descriptor and keeps dumpability
  disabled while provider code runs. This is not a seccomp/Landlock jail.
- Kernels/conditions: all helper runs.
- Disclosure: usage attested-capture workflow; helper must match the
  provider ABI/libc and never carries capabilities or set-id.
- The helper runs vendor code unsandboxed as an ordinary user.
- Planned: v0.3.0 owner decision (jail policy; hostile-provider tests if
  pursued).

## Packaging

### Toolchain: 1.101.0 only; 1.88 MSRV retired

- What the user sees: the release compiler (`.release-rust-version`,
  currently 1.101.0) is the only supported toolchain (edition 2024, Linux
  x86-64). The 1.88 floor and its CI job are gone; build containers use
  `rust:1.99.1` until the registry has images for the release compiler.
  `crates/ebpf-common` stays at rust-version 1.97 because the pinned BPF nightly-2026-05-20 (rustc 1.97) also compiles it.
- Kernels/conditions: all builds.
- Disclosure: `docs/install.md` build section, `docs/development.md`, contract
  test `ebpf_common_rust_version_matches_the_bpf_nightly`.
- Workaround: install 1.101.0 (`mise install`).
- Planned: v0.3.0 (C7 BPF campaign: bump the nightly in one verifier/vng
  matrix run, then raise `ebpf-common` to the release major.minor).

### No long-soak or continuous-service claim (DR-19)

- What the user sees: no 4 h / 24 h soak evidence exists; 30 minutes is the
  Phase 5 minimum. This document makes no DaemonSet/continuous-service
  claim.
- Kernels/conditions: long runs.
- Disclosure: this row; resource return-to-baseline, losses and tickets
  are reported per run, not as a soak promise.
- Workaround: split long captures; watch `observation.lifecycle` and
  `kernel_control`.
- Planned: v0.3.0 (Task 8/C3: ≥4 h on the final candidate, 24 h if a
  continuous claim is made).

### DaemonSet has no upgrade story

- What the user sees: `deploy/k8s` is manifests plus a kind e2e, not a
  published image or operator. Opaque schema ids and no BPF versioning mean
  a rollout loses the running capture and anything in the pod's `/tmp`
  emptyDir; nothing persists between observer pods.
- Kernels/conditions: in-cluster use.
- Disclosure: `deploy/k8s/README.md`, usage DaemonSet section.
- Workaround: copy results out before a rollout (`kubectl cp`).
- Planned: documented limit for v0.2.0; a shipped/published image stays
  parked (DR-65).

### No improvement-over-v0.1.0 claim (DR-31/32/33)

- What the user sees: no matched v0.1.0-vs-candidate numbers are published
  in v0.2.0. The fresh v0.1.0 baseline build, the historical-trigger
  reproduction (`trace --system --duration 30`), and the live
  capture-to-sample adapter for `bench-discovery --full` are C3 preflight
  and did not run. That benchmark script is no longer in the tree.
- Kernels/conditions: all performance comparisons.
- Disclosure: this row; the short-tier numbers above are absolute, not
  comparative.
- Workaround: none.
- Planned: v0.3.0 (C3: detached tag build in an owned 0700 dir, pinned
  artifacts, adapter from `evidence.scheduling`).
