#include "tld.h"
#include <stdatomic.h>

#define NTASKS 4096

static uint32_t values[NTASKS];
static uint32_t serial_values[NTASKS];
static _Atomic int exec_count[NTASKS];
static int commit_seq[NTASKS];
static int commit_n;
static int commit_err;
static uint64_t serial_hash;

static uint32_t task_value(size_t idx) {
    volatile uint32_t x = (uint32_t)idx + 1u;
    for (unsigned i = 0; i < (unsigned)(idx % 11); i++)
        x = x * 2654435761u + 1u;
    return (x ^ (uint32_t)(idx * 2654435761u)) | 1u;
}

static void task(void *arg, size_t idx) {
    (void)arg;
    atomic_fetch_add_explicit(&exec_count[idx], 1, memory_order_relaxed);
    values[idx] = task_value(idx);
}

static void commit(void *arg, size_t idx) {
    (void)arg;
    if (atomic_load_explicit(&exec_count[idx], memory_order_relaxed) != 1 ||
        values[idx] != serial_values[idx]) {
        commit_err = 1;
    }
    if (idx == 0) {
        /* No commit may run until every task has finished. */
        for (size_t i = 0; i < NTASKS; i++) {
            if (atomic_load_explicit(&exec_count[i], memory_order_relaxed) != 1 ||
                values[i] != serial_values[i]) {
                commit_err = 1;
                break;
            }
        }
    }
    commit_seq[commit_n++] = (int)idx;
}

static void reset(void) {
    commit_n = 0;
    commit_err = 0;
    memset(values, 0, sizeof(values));
    memset(commit_seq, 0, sizeof(commit_seq));
    for (size_t i = 0; i < NTASKS; i++)
        atomic_store_explicit(&exec_count[i], 0, memory_order_relaxed);
}

static int check_round(const char *what, int check_commit) {
    reset();
    if (check_commit) pool_parallel_ordered(task, commit, NULL, NTASKS);
    else pool_parallel(task, NULL, NTASKS);
    if (check_commit) {
        if (commit_n != NTASKS) {
            fprintf(stderr, "%s: committed %d of %d\n", what, commit_n, NTASKS);
            return 1;
        }
        if (commit_err) {
            fprintf(stderr, "%s: commit saw a missing task result\n", what);
            return 1;
        }
        for (size_t i = 0; i < NTASKS; i++) {
            if (commit_seq[i] != (int)i) {
                fprintf(stderr, "%s: commit order broke at %zu (got %d)\n",
                        what, i, commit_seq[i]);
                return 1;
            }
        }
    }
    uint64_t h = 1469598103934665603ull;
    for (size_t i = 0; i < NTASKS; i++) {
        if (atomic_load_explicit(&exec_count[i], memory_order_relaxed) != 1) {
            fprintf(stderr, "%s: task %zu ran %d times\n", what, i,
                    atomic_load_explicit(&exec_count[i], memory_order_relaxed));
            return 1;
        }
        if (values[i] != serial_values[i]) {
            fprintf(stderr, "%s: value differs at %zu\n", what, i);
            return 1;
        }
        h ^= values[i];
        h *= 1099511628211ull;
    }
    if (h != serial_hash) {
        fprintf(stderr, "%s: hash %016llx != serial %016llx\n", what,
                (unsigned long long)h, (unsigned long long)serial_hash);
        return 1;
    }
    return 0;
}

int main(void) {
    for (size_t i = 0; i < NTASKS; i++) serial_values[i] = task_value(i);
    uint64_t h = 1469598103934665603ull;
    for (size_t i = 0; i < NTASKS; i++) {
        h ^= serial_values[i];
        h *= 1099511628211ull;
    }
    serial_hash = h;

    /* --no-threads path: no workers, tasks and commit run inline in order. */
    pool_init(0);
    int rc = check_round("serial", 1);
    if (pool_workers() != 1) {
        fprintf(stderr, "serial: pool_workers=%d\n", pool_workers());
        rc = 1;
    }
    pool_shutdown();

    /* Threaded pool: commit order and results must not depend on scheduling. */
    pool_init(3);
    if (pool_workers() != 4) {
        fprintf(stderr, "threaded: pool_workers=%d\n", pool_workers());
        rc = 1;
    }
    for (int round = 0; round < 32 && rc == 0; round++)
        rc = check_round("threaded", 1);

    /* pool_parallel alone still fills every index exactly once. */
    for (int round = 0; round < 8 && rc == 0; round++)
        rc = check_round("parallel", 0);
    pool_shutdown();

    /* A pool can be shut down and started again with a new worker count. */
    pool_init(2);
    rc |= check_round("reinit", 1);
    pool_parallel_ordered(task, NULL, NULL, NTASKS);
    pool_shutdown();

    if (rc == 0) printf("pool ok\n");
    return rc;
}
