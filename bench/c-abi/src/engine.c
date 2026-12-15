/** Loads the engine named on the command line and resolves the table in engine.h. */
#include "engine.h"

#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>

cb_engine cb;

static void* resolve(void* lib, const char* name) {
    void* fn = dlsym(lib, name);
    if (!fn) {
        fprintf(stderr, "the engine lacks %s: %s\n", name, dlerror());
        exit(1);
    }
    return fn;
}

void cb_load(const char* path) {
    void* lib = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!lib) {
        fprintf(stderr, "cannot load %s: %s\n", path, dlerror());
        exit(1);
    }
#define CB_RESOLVE(name) cb.name = (__typeof__(cb.name))resolve(lib, "cipherbird_" #name);
    CB_FUNCTIONS(CB_RESOLVE)
#undef CB_RESOLVE
}

void cb_ok(CryptoStatus status, const char* what) {
    if (status == CIPHERBIRD_OK) return;
    fprintf(stderr, "%s failed: %d %s\n", what, status, cb.last_error());
    exit(1);
}
