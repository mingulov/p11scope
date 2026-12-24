/* SPDX-License-Identifier: GPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> */
/* truth-tables: where a provider's PKCS#11 functions are, as file offsets.
 * The list scripts/record-truth.py sets its trace probes from. It asks the
 * provider itself and uses nothing of p11scope.
 *
 *   truth-tables PROVIDER.so...
 *
 * All ways a program can reach a function count: every C_* symbol dlsym
 * finds, the table of C_GetFunctionList, the table of every "PKCS 11"
 * interface of C_GetInterfaceList and the default one of C_GetInterface,
 * and the same behind NSS's NSC_ and FC_ getters.
 * A provider's table may point into another file; that file is reported.
 * Functions made at run time (anonymous memory, libffi, a new table for each
 * caller) are reported as unprobeable.
 * Nothing is initialised and no function of a table is called.
 *
 * Output, one line per way to reach a function, tab separated:
 *   place <provider number> <name> <offset, hex> <file the code is in>
 *   unprobeable <provider number> <name> <why>
 *   prefix <provider number> <major>.<minor>   (newer than this program: the
 *                                             known functions are listed)
 * Exit 0, 2 usage, 3 a provider did not load or gave no table.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef unsigned long CK_RV;
typedef struct { unsigned char major, minor; } CK_VERSION;
typedef struct { char *name; void *table; unsigned long flags; } CK_INTERFACE;

/* The standard functions in the order of the function list structure. */
static const char *const NAMES[104] = {
    "C_Initialize", "C_Finalize", "C_GetInfo", "C_GetFunctionList", "C_GetSlotList",
    "C_GetSlotInfo", "C_GetTokenInfo", "C_GetMechanismList", "C_GetMechanismInfo",
    "C_InitToken", "C_InitPIN", "C_SetPIN", "C_OpenSession", "C_CloseSession",
    "C_CloseAllSessions", "C_GetSessionInfo", "C_GetOperationState",
    "C_SetOperationState", "C_Login", "C_Logout", "C_CreateObject", "C_CopyObject",
    "C_DestroyObject", "C_GetObjectSize", "C_GetAttributeValue", "C_SetAttributeValue",
    "C_FindObjectsInit", "C_FindObjects", "C_FindObjectsFinal", "C_EncryptInit",
    "C_Encrypt", "C_EncryptUpdate", "C_EncryptFinal", "C_DecryptInit", "C_Decrypt",
    "C_DecryptUpdate", "C_DecryptFinal", "C_DigestInit", "C_Digest", "C_DigestUpdate",
    "C_DigestKey", "C_DigestFinal", "C_SignInit", "C_Sign", "C_SignUpdate", "C_SignFinal",
    "C_SignRecoverInit", "C_SignRecover", "C_VerifyInit", "C_Verify", "C_VerifyUpdate",
    "C_VerifyFinal", "C_VerifyRecoverInit", "C_VerifyRecover", "C_DigestEncryptUpdate",
    "C_DecryptDigestUpdate", "C_SignEncryptUpdate", "C_DecryptVerifyUpdate",
    "C_GenerateKey", "C_GenerateKeyPair", "C_WrapKey", "C_UnwrapKey", "C_DeriveKey",
    "C_SeedRandom", "C_GenerateRandom", "C_GetFunctionStatus", "C_CancelFunction",
    "C_WaitForSlotEvent", "C_GetInterfaceList", "C_GetInterface", "C_LoginUser",
    "C_SessionCancel", "C_MessageEncryptInit", "C_EncryptMessage",
    "C_EncryptMessageBegin", "C_EncryptMessageNext", "C_MessageEncryptFinal",
    "C_MessageDecryptInit", "C_DecryptMessage", "C_DecryptMessageBegin",
    "C_DecryptMessageNext", "C_MessageDecryptFinal", "C_MessageSignInit", "C_SignMessage",
    "C_SignMessageBegin", "C_SignMessageNext", "C_MessageSignFinal",
    "C_MessageVerifyInit", "C_VerifyMessage", "C_VerifyMessageBegin",
    "C_VerifyMessageNext", "C_MessageVerifyFinal", "C_EncapsulateKey", "C_DecapsulateKey",
    "C_VerifySignatureInit", "C_VerifySignature", "C_VerifySignatureUpdate",
    "C_VerifySignatureFinal", "C_GetSessionValidationFlags", "C_AsyncComplete",
    "C_AsyncGetID", "C_AsyncJoin", "C_WrapKeyAuthenticated", "C_UnwrapKeyAuthenticated",
};

#define MAX_FOUND 4096
struct found { int provider; const char *name; unsigned long address; };
static struct found found[MAX_FOUND];
static int found_count;

static void add(int provider, const char *name, void *function) {
    if (!function) return;
    for (int i = 0; i < found_count; i++)
        if (found[i].provider == provider && found[i].address == (unsigned long)function &&
            found[i].name == name) return;
    if (found_count == MAX_FOUND) { fprintf(stderr, "too many functions\n"); exit(3); }
    found[found_count++] = (struct found){provider, name, (unsigned long)function};
}

/* How many functions a table of this version has; 0 = unknown layout. */
static int table_length(CK_VERSION v, int interface, int *prefix) {
    *prefix = 0;
    /* A 2.x table has the 2.x layout, however it was obtained: OpenSC lists
     * a 2.20 table among its interfaces. */
    if (v.major == 2) {
        if (v.minor == 0) return 67;
        *prefix = v.minor != 1 && v.minor != 10 && v.minor != 11 && v.minor != 20 &&
                  v.minor != 30 && v.minor != 40;
        return 68;
    }
    if (v.major != 3) return 0;
    /* A plain function list stamped 3.x stops at C_WaitForSlotEvent. */
    if (!interface) { *prefix = v.minor > 2; return 68; }
    if (v.minor <= 1) return 92;
    *prefix = v.minor > 2;
    return 104;
}

static void walk(int provider, void *table, int interface) {
    CK_VERSION version = *(CK_VERSION *)table;
    int prefix, length = table_length(version, interface, &prefix);
    if (!length) {
        printf("unprobeable\t%d\ttable\tversion %u.%u\n", provider, version.major, version.minor);
        return;
    }
    if (prefix) printf("prefix\t%d\t%u.%u\n", provider, version.major, version.minor);
    /* The structure is the version, then one pointer per function. */
    void **functions = (void **)((char *)table + sizeof(void *));
    for (int i = 0; i < length; i++) add(provider, NAMES[i], functions[i]);
}

/* The tables behind one pair of getters. */
static int tables_of(int provider, void *handle, const char *list_getter,
                     const char *interface_getter) {
    int tables = 0;
    CK_RV (*get_list)(void **) = (CK_RV (*)(void **))dlsym(handle, list_getter);
    void *table = NULL;
    if (get_list && get_list(&table) == 0 && table) {
        walk(provider, table, 0);
        tables++;
        /* The p11-kit proxy builds new functions for every caller: a program
         * can get ones that are not in this list. */
        void *again = NULL;
        int prefix, length = table_length(*(CK_VERSION *)table, 0, &prefix);
        if (length && get_list(&again) == 0 && again &&
            memcmp((char *)table + sizeof(void *), (char *)again + sizeof(void *),
                   (size_t)length * sizeof(void *)))
            printf("unprobeable\t%d\t%s\tnew functions for every caller, not all calls through "
                   "it can be seen; list the modules behind it instead\n", provider, list_getter);
    }

    CK_RV (*interfaces)(CK_INTERFACE *, unsigned long *) =
        (CK_RV (*)(CK_INTERFACE *, unsigned long *))dlsym(handle, interface_getter);
    if (interfaces) {
        CK_INTERFACE list[64];
        unsigned long count = 0;
        if (interfaces(NULL, &count) != 0 || count > 64 || (count && interfaces(list, &count) != 0)) {
            printf("unprobeable\t%d\t%s\tfailed\n", provider, interface_getter);
        } else {
            for (unsigned long i = 0; i < count; i++) {
                if (!list[i].name || !list[i].table || strcmp(list[i].name, "PKCS 11")) continue;
                walk(provider, list[i].table, 1);
                tables++;
            }
        }
    }
    return tables;
}

static int load(int provider, const char *path) {
    void *handle = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!handle) { fprintf(stderr, "%s\n", dlerror()); return -1; }
    for (int i = 0; i < 104; i++) add(provider, NAMES[i], dlsym(handle, NAMES[i]));

    int tables = tables_of(provider, handle, "C_GetFunctionList", "C_GetInterfaceList");
    /* NSS softokn reaches its own tables by other names: NSC_ normally, FC_
     * in FIPS mode. */
    tables += tables_of(provider, handle, "NSC_GetFunctionList", "NSC_GetInterfaceList");
    tables += tables_of(provider, handle, "FC_GetFunctionList", "FC_GetInterfaceList");
    CK_RV (*get_interface)(unsigned char *, CK_VERSION *, CK_INTERFACE **, unsigned long) =
        (CK_RV (*)(unsigned char *, CK_VERSION *, CK_INTERFACE **, unsigned long))
            dlsym(handle, "C_GetInterface");
    CK_INTERFACE *one = NULL;
    if (get_interface && get_interface(NULL, NULL, &one, 0) == 0 && one && one->name &&
        one->table && !strcmp(one->name, "PKCS 11")) {
        walk(provider, one->table, 1);
        tables++;
    }
    if (!tables) { fprintf(stderr, "%s: no function table\n", path); return -1; }
    return 0;
}

/* Which file and offset each address is, from this process's own mappings. */
static void report(void) {
    static char line[8192];
    static char done[MAX_FOUND];
    FILE *maps = fopen("/proc/self/maps", "r");
    if (!maps) { perror("maps"); exit(3); }
    while (fgets(line, sizeof line, maps)) {
        unsigned long low, high, offset, inode;
        char permissions[5];
        int path_at = 0;
        if (sscanf(line, "%lx-%lx %4s %lx %*x:%*x %lu %n", &low, &high, permissions,
                   &offset, &inode, &path_at) < 5) continue;
        char *path = line + path_at;
        path[strcspn(path, "\n")] = 0;
        size_t length = strlen(path);
        int file = inode && path[0] == '/' &&
                   !(length > 10 && !strcmp(path + length - 10, " (deleted)"));
        /* Code in libffi is a closure made at run time: its one trampoline
         * serves every closure of every program. */
        if (file && !strncmp(strrchr(path, '/') + 1, "libffi.", 7)) file = 0;
        for (int i = 0; i < found_count; i++) {
            if (done[i] || found[i].address < low || found[i].address >= high) continue;
            done[i] = 1;
            if (permissions[2] != 'x' || !file)
                printf("unprobeable\t%d\t%s\tnot code of a file\n", found[i].provider, found[i].name);
            else
                printf("place\t%d\t%s\t0x%lx\t%s\n", found[i].provider, found[i].name,
                       offset + found[i].address - low, path);
        }
    }
    fclose(maps);
    for (int i = 0; i < found_count; i++)
        if (!done[i])
            printf("unprobeable\t%d\t%s\tnot mapped\n", found[i].provider, found[i].name);
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: truth-tables PROVIDER.so...\n"); return 2; }
    for (int i = 1; i < argc; i++)
        if (load(i - 1, argv[i])) return 3;
    report();
    return fflush(stdout) ? 3 : 0;
}
