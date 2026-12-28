/* SPDX-License-Identifier: GPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Denis Mingulov */
/* Short-lived SoftHSM caller: init, login, RSA signs, exit.
 *
 * Usage: shortlived-sign PROVIDER PIN SLEEP_MS [ITERS INTERVAL_MS]
 *
 * dlopens PROVIDER (SoftHSM), C_Initialize, opens a read-write session on
 * the first slot with a token, logs in as CKU_USER with the PIN passed as
 * argv[2], finds the private key with CKA_ID 01:02, performs ITERS
 * CKM_SHA256_RSA_PKCS C_Sign calls over 32 bytes (default 1) spaced
 * INTERVAL_MS apart (default 0), sleeps SLEEP_MS milliseconds, then logs
 * out and exits. Prints "lifetime_ms=<n> signs=<n>" (CLOCK_MONOTONIC from
 * process start to just before exit) on stdout for the harness.
 *
 * Exit 0 on verified signs, 1 when a PKCS#11 call fails, 2 on
 * usage/setup failure. LP64 only.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "../pkcs11-calls.h"

static uint64_t clock_ns(void) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint64_t)now.tv_sec * 1000000000u + (uint64_t)now.tv_nsec;
}

int main(int argc, char **argv) {
    uint64_t t0 = clock_ns();
    if (argc != 4 && argc != 6) {
        fprintf(stderr, "usage: %s PROVIDER PIN SLEEP_MS [ITERS INTERVAL_MS]\n",
                argc > 0 ? argv[0] : "shortlived-sign");
        return 2;
    }
    char *end = NULL;
    unsigned long sleep_ms = strtoul(argv[3], &end, 10);
    if (*end != '\0' || sleep_ms > 60000) {
        fprintf(stderr, "shortlived-sign: SLEEP_MS must be 0..60000\n");
        return 2;
    }
    /* Map-only mode: PIN "-" maps the provider, makes no PKCS#11 call,
     * sleeps, exits. Tests discovery/admission without observed calls. */
    int map_only = strcmp(argv[2], "-") == 0;
    unsigned long iters = 1, interval_ms = 0;
    if (argc == 6) {
        iters = strtoul(argv[4], &end, 10);
        if (*end != '\0' || iters == 0 || iters > 100000) {
            fprintf(stderr, "shortlived-sign: ITERS must be 1..100000\n");
            return 2;
        }
        interval_ms = strtoul(argv[5], &end, 10);
        if (*end != '\0' || interval_ms > 60000) {
            fprintf(stderr, "shortlived-sign: INTERVAL_MS must be 0..60000\n");
            return 2;
        }
    }
    void *handle = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (handle == NULL) {
        fprintf(stderr, "shortlived-sign: cannot open provider: %s\n",
                dlerror());
        return 2;
    }
    CK_C_GetFunctionList get_list =
        (CK_C_GetFunctionList)dlsym(handle, "C_GetFunctionList");
    CK_FUNCTION_LIST *fl = NULL;
    if (map_only) {
        /* Note: C_GetFunctionList itself would be an observed call
         * (entry uprobe), so map-only mode never invokes it. */
        if (sleep_ms > 0) {
            usleep(sleep_ms * 1000);
        }
        dlclose(handle);
        uint64_t map_elapsed_ms = (clock_ns() - t0) / 1000000u;
        printf("lifetime_ms=%lu signs=map-only\n",
               (unsigned long)map_elapsed_ms);
        return 0;
    }
    if (get_list == NULL || get_list(&fl) != CKR_OK || fl == NULL) {
        fprintf(stderr, "shortlived-sign: C_GetFunctionList failed\n");
        return 2;
    }
#define CHECK(call, what)                                                  \
    do {                                                                   \
        CK_RV rv = (call);                                                 \
        if (rv != CKR_OK) {                                                \
            fprintf(stderr, "shortlived-sign: %s failed rv=0x%lx\n", what, \
                    (unsigned long)rv);                                    \
            return 1;                                                      \
        }                                                                  \
    } while (0)
    CHECK(fl->C_Initialize(NULL), "C_Initialize");
    CK_ULONG slot_count = 0;
    CHECK(fl->C_GetSlotList(1, NULL, &slot_count), "C_GetSlotList(count)");
    if (slot_count == 0) {
        fprintf(stderr, "shortlived-sign: no token slot\n");
        return 1;
    }
    CK_SLOT_ID *slots = calloc(slot_count, sizeof(*slots));
    if (slots == NULL) {
        return 2;
    }
    CHECK(fl->C_GetSlotList(1, slots, &slot_count), "C_GetSlotList");
    CK_SESSION_HANDLE session = 0;
    CHECK(fl->C_OpenSession(slots[0], CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL,
                            NULL, &session),
          "C_OpenSession");
    free(slots);
    size_t pin_len = strlen(argv[2]);
    CHECK(fl->C_Login(session, CKU_USER, (CK_CHAR_PTR)argv[2],
                      (CK_ULONG)pin_len),
          "C_Login");
    CK_BYTE key_id[2] = {0x01, 0x02};
    CK_ULONG klass = CKO_PRIVATE_KEY;
    CK_ATTRIBUTE tmpl[2] = {
        {CKA_CLASS, &klass, sizeof(klass)},
        {CKA_ID, key_id, sizeof(key_id)},
    };
    CHECK(fl->C_FindObjectsInit(session, tmpl, 2), "C_FindObjectsInit");
    CK_OBJECT_HANDLE key = 0;
    CK_ULONG found = 0;
    CHECK(fl->C_FindObjects(session, &key, 1, &found), "C_FindObjects");
    CHECK(fl->C_FindObjectsFinal(session), "C_FindObjectsFinal");
    if (found == 0) {
        fprintf(stderr, "shortlived-sign: key id 0102 not found\n");
        return 1;
    }
    CK_MECHANISM mech = {CKM_SHA256_RSA_PKCS, NULL, 0};
    CK_BYTE data[32];
    memset(data, 0xA5, sizeof(data));
    for (unsigned long i = 0; i < iters; i++) {
        CHECK(fl->C_SignInit(session, &mech, key), "C_SignInit");
        CK_BYTE sig[512];
        CK_ULONG sig_len = sizeof(sig);
        CHECK(fl->C_Sign(session, data, sizeof(data), sig, &sig_len), "C_Sign");
        if (sig_len == 0) {
            fprintf(stderr, "shortlived-sign: empty signature\n");
            return 1;
        }
        if (interval_ms > 0 && i + 1 < iters) {
            usleep(interval_ms * 1000);
        }
    }
    if (sleep_ms > 0) {
        usleep(sleep_ms * 1000);
    }
    CHECK(fl->C_Logout(session), "C_Logout");
    CHECK(fl->C_CloseSession(session), "C_CloseSession");
    CHECK(fl->C_Finalize(NULL), "C_Finalize");
    uint64_t elapsed_ms = (clock_ns() - t0) / 1000000u;
    printf("lifetime_ms=%lu signs=%lu\n", (unsigned long)elapsed_ms,
           (unsigned long)iters);
    return 0;
}
