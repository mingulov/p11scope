/* SPDX-License-Identifier: GPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> */
/* mt_fork: multi-process deterministic mixed-function SoftHSM2 workload.
 *
 * usage: mt_fork MODULE PROCS THREADS ITERS GATE ERRORS
 *
 * The parent forks PROCS children before READY; every child waits on the
 * same gate, then runs the mt_mixed sessions workload (THREADS threads x
 * ITERS mixed iterations plus ERRORS bogus-handle probes per thread) and
 * reports its exact counts through a pipe. The parent prints one TARGET set, one
 * READY and one merged LEDGER v2, so the system-scope cell judges the
 * combined multi-process total exactly like a single workload. Any
 * child failure exits nonzero with no LEDGER. MT_MIXED_HOLD=1 holds the
 * parent AND the children after LEDGER (witness rows bind only to live
 * incarnations); the parent forwards SIGTERM/SIGINT to the children and
 * every process exits 0. Without the hold, children exit once counted.
 * MT_FORK_BARRIER=<fifo> instead holds every process on a barrier past
 * LEDGER: every process opens the harness-held fifo before the gate (so
 * a descheduled opener can never arrive after the release), each child
 * then blocks reading to EOF, and the parent blocks for EOF too,
 * failing loud if any child dies first (an early exit the strict cell
 * must refuse). The harness closes its writer only after the observer
 * stopped and the census trailer is durable, then the parent reaps
 * every child and exits 0. With no writer at all the opens hang and
 * the harness timeout fails loud; the barrier takes precedence over
 * MT_MIXED_HOLD when both are set.
 * MT_FORK_SABOTAGE_SKIP_BARRIER=1 is test-only sabotage: child zero
 * skips the barrier drain and exits 0 right after reporting counts,
 * so the early-exit refusal is testable for a clean-looking exit.
 * Production never sets it.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>

#define MT_MIXED_AS_LIB 1
#include "mt_mixed.c"

#ifndef PR_SET_PDEATHSIG
#define PR_SET_PDEATHSIG 1
#endif

static void mf_xread(int fd, void *buf, size_t len)
{
    size_t got = 0;
    while (got < len) {
        ssize_t n = read(fd, (char *)buf + got, len - got);
        if (n <= 0) {
            fprintf(stderr, "mt_fork: short child count read: %s\n",
                    n ? strerror(errno) : "eof");
            exit(1);
        }
        got += (size_t)n;
    }
}

static void mf_xwrite(int fd, const void *buf, size_t len)
{
    size_t done = 0;
    while (done < len) {
        ssize_t n = write(fd, (const char *)buf + done, len - done);
        if (n <= 0) {
            fprintf(stderr, "mt_fork: child count write failed\n");
            exit(1);
        }
        done += (size_t)n;
    }
}

/* Barrier EOF probe: 1 once the harness closed its fifo writer (EOF
 * persists, so draining here never hides the release from a later
 * probe), 0 on timeout, -1 on error. Data bytes are ignored; the
 * harness never writes, the close is the release. */
static int mf_barrier_eof(int bfd, int timeout_ms)
{
    for (;;) {
        struct pollfd pfd;
        ssize_t n;
        char buf[64];
        pfd.fd = bfd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        n = poll(&pfd, 1, timeout_ms);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return (int)n;
        n = read(bfd, buf, sizeof buf);
        if (n == 0)
            return 1;
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            return -1;
    }
}

static int mf_barrier_open(const char *path)
{
    struct stat st;
    int bfd = open(path, O_RDONLY);
    if (bfd < 0) {
        fprintf(stderr, "mt_fork: barrier open %s failed: %s\n", path, strerror(errno));
        return -1;
    }
    /* A regular file reads EOF at once and would silently skip the
     * hold; only a fifo (or pipe) blocks to the harness release. */
    if (fstat(bfd, &st) != 0 || !S_ISFIFO(st.st_mode)) {
        fprintf(stderr, "mt_fork: barrier %s is not a fifo\n", path);
        close(bfd);
        return -1;
    }
    return bfd;
}

/* Child half: block the already-open fifo to EOF. Any failure exits
 * nonzero so the parent reaps it as an early exit rather than a clean
 * worker. */
static void mf_child_barrier(int bfd)
{
    if (mf_barrier_eof(bfd, -1) != 1) {
        fprintf(stderr, "mt_fork: barrier wait failed\n");
        close(bfd);
        _exit(1);
    }
    close(bfd);
}

/* Parent half: wait for the release on the already-open fifo, failing
 * loud if any child dies first. A status-0 reap is re-probed for EOF
 * so a clean exit racing the release poll is not misjudged early; a
 * signaled or nonzero reap is always an early exit. Exits nonzero on
 * any early exit. */
static void mf_parent_barrier(int bfd, pid_t *children, long procs)
{
    for (;;) {
        long p;
        int e = mf_barrier_eof(bfd, 10);
        if (e < 0) {
            fprintf(stderr, "mt_fork: barrier wait failed\n");
            exit(1);
        }
        if (e > 0)
            break;
        for (p = 0; p < procs; p++) {
            int status = 0;
            pid_t got;
            if (children[p] <= 0)
                continue;
            do {
                got = waitpid(children[p], &status, WNOHANG);
            } while (got < 0 && errno == EINTR);
            if (got <= 0)
                continue;
            children[p] = 0;
            if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
                fprintf(stderr, "mt_fork: child died before barrier release\n");
                exit(1);
            }
            e = mf_barrier_eof(bfd, 0);
            if (e < 0) {
                fprintf(stderr, "mt_fork: barrier wait failed\n");
                exit(1);
            }
            if (e == 0) {
                fprintf(stderr, "mt_fork: child exited before barrier release\n");
                exit(1);
            }
            goto released;
        }
    }
released:
    close(bfd);
    for (long p = 0; p < procs; p++) {
        int status = 0;
        if (children[p] <= 0)
            continue;
        while (waitpid(children[p], &status, 0) < 0 && errno == EINTR)
            ;
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            fprintf(stderr, "mt_fork: child %d failed\n", (int)children[p]);
            exit(1);
        }
    }
}

int main(int argc, char **argv)
{
    struct mt_ctx ctx;
    struct mt_counts grand, one;
    long procs, threads, iters, errors;
    if (argc != 7) {
        fprintf(stderr, "usage: %s MODULE PROCS THREADS ITERS GATE ERRORS\n", argv[0]);
        return 2;
    }
    procs = atol(argv[2]);
    threads = atol(argv[3]);
    iters = atol(argv[4]);
    errors = atol(argv[6]);
    if (procs < 1 || procs > 16 || threads < 1 || threads > 256 || iters < 1 || errors < 0 ||
        errors > 100000) {
        fprintf(stderr, "bad PROCS/THREADS/ITERS/ERRORS\n");
        return 2;
    }
    memset(&ctx, 0, sizeof ctx);
    ctx.threads = (int)threads;
    ctx.iters = (int)iters;
    ctx.errors = (int)errors;
    mt_setup(&ctx.fns, &ctx.slot, argv[1]);
    mt_emit_targets(ctx.fns);
    /* Fork before READY so every workload process exists when the observer
     * attaches; children wait on the same gate and run after release. */
    {
        const char *barrier = getenv("MT_FORK_BARRIER");
        int (*pipefds)[2] = calloc((size_t)procs, sizeof *pipefds);
        pid_t *children = calloc((size_t)procs, sizeof *children);
        int bar_fd = -1;
        if (!pipefds || !children) {
            perror("mt_fork: alloc");
            return 1;
        }
        for (long p = 0; p < procs; p++) {
            pid_t child;
            if (pipe(pipefds[p]) != 0) {
                perror("mt_fork: pipe");
                return 1;
            }
            child = fork();
            if (child < 0) {
                perror("mt_fork: fork");
                return 1;
            }
            if (child == 0) {
                /* No stdio here: only the parent prints TARGET/READY/LEDGER.
                 * Children never finalize the inherited library. */
                const char *hold, *barrier;
                int bar_fd = -1;
                close(pipefds[p][0]);
                /* Open the barrier fifo before the gate: a writer is held
                 * from the start, so this never blocks, and no opener can
                 * arrive after the release. Without a writer at all it
                 * hangs and the harness timeout fails loud. */
                barrier = getenv("MT_FORK_BARRIER");
                if (barrier && *barrier) {
                    bar_fd = mf_barrier_open(barrier);
                    if (bar_fd < 0)
                        _exit(1);
                }
                prctl(PR_SET_PDEATHSIG, SIGTERM);
                mt_wait_gate(argv[5]);
                mt_run(&ctx, 0, &one);
                mt_verify(&one, (unsigned long)threads, (unsigned long)iters,
                          (unsigned long)errors, (unsigned long)threads, 0);
                mf_xwrite(pipefds[p][1], &one, sizeof one);
                close(pipefds[p][1]);
                /* Held mode keeps children alive for pass-based observers
                 * (witness rows bind only to live incarnations); the
                 * parent forwards termination, the death signal is backup.
                 * The barrier instead holds every child past LEDGER until
                 * the harness closes its fifo writer. */
                if (bar_fd >= 0) {
                    const char *sabotage = getenv("MT_FORK_SABOTAGE_SKIP_BARRIER");
                    if (p == 0 && sabotage && !strcmp(sabotage, "1")) {
                        close(bar_fd);
                        _exit(0);
                    }
                    mf_child_barrier(bar_fd);
                    _exit(0);
                }
                hold = getenv("MT_MIXED_HOLD");
                if (hold && !strcmp(hold, "1"))
                    mt_hold_if_asked();
                _exit(0);
            }
            children[p] = child;
            printf("CHILD pid=%d\n", (int)child);
            fflush(stdout);
            close(pipefds[p][1]);
        }
        /* The parent opens its own barrier read end before READY (after
         * the fork loop, so children never inherit it): like the
         * children, it never blocks with a writer held, and hangs to
         * the harness timeout without one. */
        if (barrier && *barrier) {
            bar_fd = mf_barrier_open(barrier);
            if (bar_fd < 0)
                return 1;
        }
        printf("READY pid=%d\n", (int)getpid());
        fflush(stdout);
        mt_wait_gate(argv[5]);
        {
            const char *hold = getenv("MT_MIXED_HOLD");
            int barrier_mode = bar_fd >= 0;
            int holding = (hold && !strcmp(hold, "1")) || barrier_mode;
            memset(&grand, 0, sizeof grand);
            for (long p = 0; p < procs; p++) {
                mf_xread(pipefds[p][0], &one, sizeof one);
                close(pipefds[p][0]);
                if (!holding) {
                    int status;
                    while (waitpid(children[p], &status, 0) < 0 && errno == EINTR)
                        ;
                    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
                        fprintf(stderr, "mt_fork: child %d failed\n", (int)children[p]);
                        return 1;
                    }
                }
                mt_add(&grand, &one);
            }
            mt_finalize(ctx.fns, &grand);
            mt_verify(&grand, (unsigned long)(procs * threads), (unsigned long)iters,
                      (unsigned long)errors, (unsigned long)(procs * threads), 1);
            mt_emit_ledger(&grand);
            if (barrier_mode) {
                /* Barrier release, then reap: no worker exits until the
                 * harness closed its writer past the census trailer. */
                mf_parent_barrier(bar_fd, children, procs);
            } else if (holding) {
                /* Forward termination to the held children, then reap. */
                mt_hold_if_asked();
                for (long p = 0; p < procs; p++)
                    kill(children[p], SIGTERM);
                for (long p = 0; p < procs; p++) {
                    int status;
                    while (waitpid(children[p], &status, 0) < 0 && errno == EINTR)
                        ;
                    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
                        fprintf(stderr, "mt_fork: child %d failed\n", (int)children[p]);
                        return 1;
                    }
                }
            }
        }
        free(pipefds);
        free(children);
    }
    return 0;
}
