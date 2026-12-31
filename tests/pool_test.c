#include "tld.h"
#include <stdatomic.h>

#define NTASKS 1024
#define NINNER 8

typedef struct {
    int seen[NTASKS];
    int vals[NTASKS];
    int inner_seen[NINNER];
    int inner_vals[NINNER];
} Work;

static void inner_task(void *arg, size_t idx) {
    Work *w = arg;
    atomic_fetch_add((_Atomic int *)&w->inner_seen[idx], 1);
    w->inner_vals[idx] = (int)idx + 7;
}

static void task(void *arg, size_t idx) {
    Work *w = arg;
    atomic_fetch_add((_Atomic int *)&w->seen[idx], 1);
    w->vals[idx] = (int)idx * 3 + 1;
    if (idx == 0) pool_parallel(inner_task, w, NINNER);
}

static int check_work(const Work *w) {
    for (int i = 0; i < NTASKS; i++) {
        if (w->seen[i] != 1) return 1;
        if (w->vals[i] != i * 3 + 1) return 2;
    }
    for (int i = 0; i < NINNER; i++) {
        if (w->inner_seen[i] != 1) return 3;
        if (w->inner_vals[i] != i + 7) return 4;
    }
    return 0;
}

int main(void) {
    int threads = pool_cpu_threads();
    int cores = pool_cpu_cores();
    int auto_threads = pool_resolve_threads(0);
    if (threads < 1 || cores < 1) return 10;
    if (auto_threads < 1 || auto_threads > threads) return 11;
    if (auto_threads > 64) {
        return 18;
    }
    if (pool_resolve_threads(1000000) != auto_threads) return 12;
    if (pool_resolve_threads(1) != 1) return 13;
    /* The 64-participant cap must hold even when topology reports more CPUs. */
    if (pool_resolve_threads_for(0, 96, 96) != 64) return 19;
    if (pool_resolve_threads_for(1000, 96, 96) != 64) return 21;
    if (pool_resolve_threads_for(4, 8, 4) != 4) return 22;
    /* Auto sizes to logical CPUs, including SMT siblings, as mold does. */
    if (pool_resolve_threads_for(0, 8, 4) != 8) return 23;
    if (pool_resolve_threads_for(0, 4, 2) != 4) return 27;
    if (pool_resolve_threads_for(2, 8, 4) != 2) return 24;
    if (pool_resolve_threads_for(0, 1, 1) != 1) return 25;

    Work w;
    memset(&w, 0, sizeof(w));
    pool_init(pool_resolve_threads(0) - 1);
    int got = pool_workers();
    if (got < 1 || got > auto_threads) return 14;
    pool_parallel(task, &w, NTASKS);
    int rc = check_work(&w);
    if (rc) return 20 + rc;
    pool_shutdown();

    Work s;
    memset(&s, 0, sizeof(s));
    pool_init(0);
    if (pool_workers() != 1) {
        return 15;
    }
    pool_parallel(task, &s, NTASKS);
    rc = check_work(&s);
    if (rc) return 30 + rc;
    if (memcmp(&w, &s, sizeof(w)) != 0) return 16;
    pool_shutdown();

    memset(&w, 0, sizeof(w));
    pool_init(1000000);
    got = pool_workers();
    if (got < 1 || got > 64) return 17;
    pool_parallel(task, &w, NTASKS);
    rc = check_work(&w);
    if (rc) return 40 + rc;
    if (memcmp(&w, &s, sizeof(w)) != 0) return 26;
    pool_shutdown();

    printf("pool ok threads=%d cores=%d auto=%d\n", threads, cores, auto_threads);
    return 0;
}
