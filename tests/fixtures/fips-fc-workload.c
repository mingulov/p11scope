/* SPDX-License-Identifier: GPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> */
/* NSS FIPS double-count cell workload (v081-fips-double-count).
 * Usage: fips-fc-workload MODULE GETLIST DBDIR PWFILE SIGNS [SETTLE_SECONDS [TOLERATE]]
 *
 * SETTLE_SECONDS (default 0) sleeps after the table is in hand and
 * before the first call, so the observer finishes late discovery
 * and attach; scripted calls start only after the settle, so no run
 * misses pre-attach calls and the LEDGER stays exact.
 *
 * TOLERATE (default 0) expects the C-table login premise to fail:
 * when 1 and C_Login fails with CKR_USER_TYPE_INVALID (259, NSS
 * FIPS rejects CKU_USER login via the C table on a FIPS-mode DB),
 * the batch finalizes without the find and sign steps and still
 * prints its LEDGER (without find and sign keys) with exit 0. Any other
 * login result keeps strict behavior (success continues the full
 * batch, any other error exits nonzero), so an unexpected success
 * fails the cell's tolerate-shape judge instead of passing quietly.
 *
 * Opens a real PKCS#11 module, takes the function table named by
 * GETLIST (C_GetFunctionList, NSC_GetFunctionList or
 * FC_GetFunctionList), initializes it against the NSS database at
 * DBDIR, queries the v3 interface list and the first listed
 * interface (so the observer's selection bindings observe their
 * hooks; both calls are optional and counted as attempted), logs
 * into the first slot with a token, finds one private key, and
 * issues exactly SIGNS single-part C_Sign calls with
 * CKM_SHA256_RSA_PKCS (SIGNS=0 skips the sign loop and needs no
 * key). Prints one LEDGER line with the scripted per-function
 * call counts to stdout. Exits nonzero when the module cannot be
 * opened, a needed entry is missing, or any call fails.
 *
 * Only dlsym'd entry points are used, so no PKCS#11 headers are
 * needed; the function-list field order is the pinned catalog
 * (pkcs11-abi layout.rs: C_Initialize 0 ... C_SignInit 42, C_Sign
 * 43). LP64-only. The password comes from PWFILE (never argv).
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef unsigned long ck_ulong_t;
typedef ck_ulong_t ck_rv_t;
typedef ck_ulong_t ck_slot_id_t;
typedef ck_ulong_t ck_session_t;
typedef ck_ulong_t ck_object_t;
typedef ck_ulong_t ck_mechanism_type_t;

#define CKR_OK 0UL
#define CKU_USER 1UL
#define CKO_PRIVATE_KEY 3UL
#define CKA_CLASS 0UL
#define CKM_SHA256_RSA_PKCS 0x40UL
#define CKF_SERIAL_SESSION 4UL
#define CKF_RW_SESSION 2UL
#define CKF_TOKEN_PRESENT 1UL
#define CKR_USER_TYPE_INVALID 259UL

/* PKCS#11 v3.0 interface query shapes (no headers needed). */
typedef struct {
    unsigned char major;
    unsigned char minor;
} ck_version_t;
typedef struct {
    char *name;
    ck_version_t *version;
    ck_ulong_t flags;
} ck_interface_t;

typedef struct {
    ck_ulong_t type;
    void *value;
    ck_ulong_t value_len;
} ck_attribute_t;

typedef struct {
    ck_mechanism_type_t mechanism;
    void *parameter;
    ck_ulong_t parameter_len;
} ck_mechanism_t;

static void *need_symbol(void *handle, const char *name)
{
    dlerror();
    void *symbol = dlsym(handle, name);
    const char *error = dlerror();
    if (error != NULL || symbol == NULL) {
        fprintf(stderr, "workload: missing %s: %s\n", name,
                error != NULL ? error : "null symbol");
        exit(3);
    }
    return symbol;
}

static void *table_fn(void *table, int index)
{
    /* CK_FUNCTION_LIST.version is 8 bytes on LP64, then pointers. */
    void **slot = (void **)((char *)table + 8 + (size_t)index * 8);
    if (*slot == NULL) {
        fprintf(stderr, "workload: table entry %d is NULL\n", index);
        exit(3);
    }
    return *slot;
}

int main(int argc, char **argv)
{
    if (sizeof(unsigned long) != 8 || sizeof(void *) != 8) {
        fprintf(stderr, "workload: LP64 only\n");
        return 3;
    }
    if (argc < 6 || argc > 8) {
        fprintf(stderr, "usage: %s MODULE GETLIST DBDIR PWFILE SIGNS [SETTLE_SECONDS [TOLERATE]]\n", argv[0]);
        return 2;
    }
    const char *module = argv[1];
    const char *getlist = argv[2];
    const char *dbdir = argv[3];
    const char *pwfile = argv[4];
    long signs = strtol(argv[5], NULL, 10);
    if (signs < 0 || signs > 100000) {
        fprintf(stderr, "workload: SIGNS must be 0..100000\n");
        return 2;
    }
    long settle = 0;
    if (argc >= 7) {
        settle = strtol(argv[6], NULL, 10);
        if (settle < 0 || settle > 600) {
            fprintf(stderr, "workload: SETTLE_SECONDS must be 0..600\n");
            return 2;
        }
    }
    long tolerate = 0;
    if (argc == 8) {
        tolerate = strtol(argv[7], NULL, 10);
        if (tolerate != 0 && tolerate != 1) {
            fprintf(stderr, "workload: TOLERATE must be 0 or 1\n");
            return 2;
        }
    }
    FILE *pf = fopen(pwfile, "r");
    if (pf == NULL) {
        fprintf(stderr, "workload: cannot open pwfile\n");
        return 3;
    }
    char password[256];
    if (fgets(password, sizeof(password), pf) == NULL) {
        fprintf(stderr, "workload: cannot read pwfile\n");
        fclose(pf);
        return 3;
    }
    fclose(pf);
    password[strcspn(password, "\r\n")] = '\0';

    void *handle = dlopen(module, RTLD_NOW | RTLD_LOCAL);
    if (handle == NULL) {
        fprintf(stderr, "workload: dlopen %s: %s\n", module, dlerror());
        return 3;
    }
    ck_rv_t (*get_function_list)(void **) = need_symbol(handle, getlist);
    void *table = NULL;
    if (get_function_list(&table) != CKR_OK || table == NULL) {
        fprintf(stderr, "workload: %s failed\n", getlist);
        return 3;
    }
    if (settle > 0) {
        sleep((unsigned int)settle);
    }
    enum {
        I_INIT = 0, I_FINI = 1, I_SLOTS = 4, I_OPEN = 12, I_LOGIN = 18,
        I_FIND_INIT = 26, I_FIND = 27, I_FIND_FINI = 28,
        I_SIGN_INIT = 42, I_SIGN = 43,
    };
    ck_rv_t (*c_initialize)(void *) = table_fn(table, I_INIT);
    ck_rv_t (*c_finalize)(void *) = table_fn(table, I_FINI);
    ck_rv_t (*c_get_slot_list)(unsigned char, ck_slot_id_t *, ck_ulong_t *) =
        table_fn(table, I_SLOTS);
    ck_rv_t (*c_open_session)(ck_slot_id_t, ck_ulong_t, void *,
                              void *, ck_session_t *) = table_fn(table, I_OPEN);
    ck_rv_t (*c_login)(ck_session_t, ck_ulong_t, unsigned char *,
                       ck_ulong_t) = table_fn(table, I_LOGIN);
    ck_rv_t (*c_find_init)(ck_session_t, ck_attribute_t *,
                           ck_ulong_t) = table_fn(table, I_FIND_INIT);
    ck_rv_t (*c_find)(ck_session_t, ck_object_t *,
                      ck_ulong_t, ck_ulong_t *) = table_fn(table, I_FIND);
    ck_rv_t (*c_find_fini)(ck_session_t) = table_fn(table, I_FIND_FINI);
    ck_rv_t (*c_sign_init)(ck_session_t, ck_mechanism_t *,
                           ck_object_t) = table_fn(table, I_SIGN_INIT);
    ck_rv_t (*c_sign)(ck_session_t, unsigned char *, ck_ulong_t,
                      unsigned char *, ck_ulong_t *) = table_fn(table, I_SIGN);

    char init_args[1024];
    if (snprintf(init_args, sizeof(init_args), "configdir='sql:%s' ", dbdir) < 0 ||
        (size_t)snprintf(NULL, 0, "configdir='sql:%s' ", dbdir) >= sizeof(init_args)) {
        fprintf(stderr, "workload: dbdir too long\n");
        return 3;
    }
    /* C_Initialize takes CK_C_INITIALIZE_ARGS_NSS*: the standard
     * CreateMutex/DestroyMutex/LockMutex/UnlockMutex/flags prefix,
     * then LibraryParameters (the config string) and pReserved
     * (NULL). See the NSS FIPS Module Specification. */
    void *init_struct[7] = {NULL, NULL, NULL, NULL, NULL, init_args, NULL};
    ck_rv_t rv = c_initialize(init_struct);
    if (rv != CKR_OK) {
        fprintf(stderr, "workload: C_Initialize rv=%lu\n", rv);
        return 3;
    }
    /* Exercise the v3 interface getters once each so the observer's
     * selection bindings observe their hooks; an unobserved binding
     * gaps the cell as absent_uncovered. Both exports are optional
     * (absent exports mean no hooks): counts are attempts, and any
     * return value still observes the hook. */
    long gil_calls = 0;
    long gi_calls = 0;
    ck_rv_t (*c_get_interface_list)(ck_interface_t **, ck_ulong_t *);
    ck_rv_t (*c_get_interface)(char *, ck_version_t *, ck_interface_t **,
                               ck_ulong_t);
    dlerror();
    c_get_interface_list = dlsym(handle, "C_GetInterfaceList");
    c_get_interface = dlsym(handle, "C_GetInterface");
    dlerror();
    ck_interface_t *if_list = NULL;
    ck_ulong_t if_count = 0;
    if (c_get_interface_list != NULL) {
        gil_calls = 1;
        if (c_get_interface_list(&if_list, &if_count) != CKR_OK) {
            if_list = NULL;
            if_count = 0;
        }
    }
    if (c_get_interface != NULL) {
        gi_calls = 1;
        if (if_list != NULL && if_count > 0 && if_list[0].name != NULL &&
            if_list[0].version != NULL) {
            ck_interface_t *iface = NULL;
            c_get_interface(if_list[0].name, if_list[0].version, &iface, 0);
        } else {
            static ck_version_t v240 = {2, 40};
            ck_interface_t *iface = NULL;
            c_get_interface("PKCS 11", &v240, &iface, 0);
        }
    }
    ck_ulong_t slot_count = 0;
    rv = c_get_slot_list(CKF_TOKEN_PRESENT, NULL, &slot_count);
    if (rv != CKR_OK || slot_count == 0) {
        fprintf(stderr, "workload: no token slots (rv=%lu count=%lu)\n", rv, slot_count);
        c_finalize(NULL);
        return 3;
    }
    ck_slot_id_t *slots = calloc(slot_count, sizeof(*slots));
    if (slots == NULL) {
        c_finalize(NULL);
        return 3;
    }
    rv = c_get_slot_list(CKF_TOKEN_PRESENT, slots, &slot_count);
    if (rv != CKR_OK) {
        fprintf(stderr, "workload: slot list rv=%lu\n", rv);
        free(slots);
        c_finalize(NULL);
        return 3;
    }
    ck_session_t session = 0;
    rv = c_open_session(slots[0], CKF_SERIAL_SESSION | CKF_RW_SESSION,
                        NULL, NULL, &session);
    free(slots);
    if (rv != CKR_OK) {
        fprintf(stderr, "workload: open session rv=%lu\n", rv);
        c_finalize(NULL);
        return 3;
    }
    rv = c_login(session, CKU_USER, (unsigned char *)password, strlen(password));
    if (rv != CKR_OK) {
        if (tolerate && rv == CKR_USER_TYPE_INVALID) {
            fprintf(stderr, "workload: tolerated login rv=%lu\n", rv);
            c_finalize(NULL);
            printf("LEDGER init=1 getinterfacelist=%ld getinterface=%ld slots=2 open=1 login=1 fini=1\n",
                   gil_calls, gi_calls);
            return 0;
        }
        fprintf(stderr, "workload: login rv=%lu\n", rv);
        c_finalize(NULL);
        return 3;
    }
    ck_ulong_t want = CKO_PRIVATE_KEY;
    ck_attribute_t tmpl[1] = {{CKA_CLASS, &want, sizeof(want)}};
    rv = c_find_init(session, tmpl, 1);
    if (rv != CKR_OK) {
        fprintf(stderr, "workload: find init rv=%lu\n", rv);
        c_finalize(NULL);
        return 3;
    }
    ck_object_t key = 0;
    ck_ulong_t found = 0;
    rv = c_find(session, &key, 1, &found);
    c_find_fini(session);
    if (rv != CKR_OK || (found == 0 && signs > 0)) {
        fprintf(stderr, "workload: no private key (rv=%lu found=%lu)\n", rv, found);
        c_finalize(NULL);
        return 3;
    }
    ck_mechanism_t mech = {CKM_SHA256_RSA_PKCS, NULL, 0};
    static unsigned char msg[32];
    static unsigned char sig[512];
    memset(msg, 0xA5, sizeof(msg));
    for (long i = 0; i < signs; i++) {
        msg[0] = (unsigned char)i;
        rv = c_sign_init(session, &mech, key);
        if (rv != CKR_OK) {
            fprintf(stderr, "workload: sign init %ld rv=%lu\n", i, rv);
            c_finalize(NULL);
            return 3;
        }
        ck_ulong_t sig_len = sizeof(sig);
        rv = c_sign(session, msg, sizeof(msg), sig, &sig_len);
        if (rv != CKR_OK) {
            fprintf(stderr, "workload: sign %ld rv=%lu\n", i, rv);
            c_finalize(NULL);
            return 3;
        }
    }
    c_finalize(NULL);
    printf("LEDGER init=1 getinterfacelist=%ld getinterface=%ld slots=2 open=1 login=1 find_init=1 find=1 find_fini=1 sign_init=%ld sign=%ld fini=1\n",
           gil_calls, gi_calls, signs, signs);
    return 0;
}
