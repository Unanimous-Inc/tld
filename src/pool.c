#include "tld.h"
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>

/* Worker pool contract.  Other phases call pool_parallel() for work whose
   results live in per-index storage, and pool_parallel_ordered() when a
   second stage must see the results in ascending index order regardless of
   thread scheduling or thread count.  pool_init(0) (--no-threads) runs both
   stages inline on the calling thread in index order.
 *
 * Sizing contract: the total number of participating threads (the caller plus
 * the helper workers) is min(requested_threads, detected logical CPUs), at
 * least 1 and at most MAX_THREADS, where logical CPUs are counted from the
 * affinity mask. This matches mold's std::thread::hardware_concurrency()
 * default, including SMT siblings. pool_resolve_threads() computes that limit;
 * the default requested count is the same auto limit.
 *
 * Ordering contract: pool_parallel(fn, arg, n) calls fn(arg, i) exactly once
 * for every i in [0, n) with the caller participating. Indices are claimed in
 * ascending order but tasks run concurrently, so a task may only write state
 * it owns (slot i or its own lock); callers merge per-index results in
 * ascending index order after the call returns, or use pool_parallel_ordered
 * whose commit stage runs in ascending index order after every task finishes.
 * Nested dispatches run inline on the calling thread; tasks must not die,
 * longjmp or shut the pool down. Output is identical at every thread count. */

#define MAX_THREADS 64
#define MAX_WORKERS (MAX_THREADS - 1)
#define MAX_CLAIM 32

typedef void (*PoolFn)(void *arg, size_t idx);

static pthread_t workers[MAX_WORKERS];
static int nworkers;
static int pool_started;
static pthread_mutex_t pm = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv_start = PTHREAD_COND_INITIALIZER;
static pthread_cond_t cv_done = PTHREAD_COND_INITIALIZER;
static _Atomic size_t next_task;
static _Atomic int dispatch_active;
static size_t task_count;
static PoolFn cur_fn;
static void *cur_arg;
static uint64_t generation;
static int active_workers;
static int shutting_down;

static int read_int_file(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    int v = -1;
    if (fscanf(f, "%d", &v) != 1) v = -1;
    fclose(f);
    return v;
}

/* Logical CPUs this process may run on. */
int pool_cpu_threads(void) {
    cpu_set_t set;
    if (sched_getaffinity(0, sizeof(set), &set) == 0) {
        int n = CPU_COUNT(&set);
        if (n > 0) return n;
    }
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    return n > 0 ? (int)n : 1;
}

/* Physical cores among the allowed logical CPUs. Falls back to the number of
   allowed logical CPUs when topology is unavailable. */
int pool_cpu_cores(void) {
    cpu_set_t set;
    int have_mask = sched_getaffinity(0, sizeof(set), &set) == 0;
    int threads = pool_cpu_threads();
    if (threads <= 1) return 1;
    if (!have_mask) return threads;
    enum { MAX_CORE_KEYS = 1024 };
    int key_pkg[MAX_CORE_KEYS], key_core[MAX_CORE_KEYS];
    int nkeys = 0;
    for (int cpu = 0; cpu < CPU_SETSIZE && cpu < 4096; cpu++) {
        if (!CPU_ISSET(cpu, &set)) continue;
        char p1[128], p2[128];
        snprintf(p1, sizeof(p1), "/sys/devices/system/cpu/cpu%d/topology/physical_package_id", cpu);
        snprintf(p2, sizeof(p2), "/sys/devices/system/cpu/cpu%d/topology/core_id", cpu);
        int pkg = read_int_file(p1);
        int core = read_int_file(p2);
        if (pkg < 0 || core < 0) return threads;
        int seen = 0;
        for (int k = 0; k < nkeys; k++) {
            if (key_pkg[k] == pkg && key_core[k] == core) { seen = 1; break; }
        }
        if (!seen) {
            if (nkeys >= MAX_CORE_KEYS) return threads;
            key_pkg[nkeys] = pkg;
            key_core[nkeys] = core;
            nkeys++;
        }
    }
    return nkeys > 0 ? nkeys : threads;
}

/* Total participating threads for a requested count (0 = auto) on a machine
   with `threads` logical CPUs and `cores` physical cores. Physical cores are
   accepted for compatibility but logical CPUs size the pool, matching mold. */
int pool_resolve_threads_for(int requested, int threads, int cores) {
    (void)cores;
    int limit = threads;
    if (limit < 1) limit = 1;
    if (limit > MAX_THREADS) limit = MAX_THREADS;
    if (requested <= 0) return limit;
    return MIN(requested, limit);
}

int pool_resolve_threads(int requested) {
    return pool_resolve_threads_for(requested, pool_cpu_threads(), pool_cpu_cores());
}

/* Claim tasks from the shared counter.  The chunk starts at MAX_CLAIM for
   long runs and shrinks as the tail approaches so one expensive task cannot
   strand a worker while keeping the atomic traffic low on large task lists.
   Lists shorter than 4096 are claimed one task at a time, so coarse tasks of
   uneven cost spread across the workers instead of landing in one chunk. */
static void run_tasks(PoolFn fn, void *arg, size_t n, int participants) {
    for (;;) {
        size_t cur = atomic_load_explicit(&next_task, memory_order_relaxed);
        if (cur >= n) break;
        size_t rem = n - cur;
        size_t chunk = rem / (size_t)(participants * 2);
        if (chunk < 1) chunk = 1;
        if (chunk > MAX_CLAIM) chunk = MAX_CLAIM;
        if (n < 4096 && chunk > 1) chunk = 1;
        size_t base = atomic_fetch_add_explicit(&next_task, chunk, memory_order_relaxed);
        if (base >= n) break;
        size_t end = base + chunk;
        if (end > n) end = n;
        for (size_t i = base; i < end; i++) fn(arg, i);
    }
}

static void *worker_main(void *unused) {
    (void)unused;
    uint64_t seen = 0;
    for (;;) {
        pthread_mutex_lock(&pm);
        while (generation == seen && !shutting_down)
            pthread_cond_wait(&cv_start, &pm);
        if (shutting_down) {
            pthread_mutex_unlock(&pm);
            return NULL;
        }
        seen = generation;
        PoolFn fn = cur_fn;
        void *arg = cur_arg;
        size_t n = task_count;
        pthread_mutex_unlock(&pm);
        run_tasks(fn, arg, n, nworkers + 1);
        pthread_mutex_lock(&pm);
        active_workers--;
        if (active_workers == 0) pthread_cond_signal(&cv_done);
        pthread_mutex_unlock(&pm);
    }
}

void pool_init(int nw) {
    if (pool_started) return;
    if (nw < 0) nw = 0;
    if (nw > MAX_WORKERS) nw = MAX_WORKERS;
    pthread_mutex_lock(&pm);
    shutting_down = 0;
    generation = 0;
    active_workers = 0;
    task_count = 0;
    cur_fn = NULL;
    cur_arg = NULL;
    atomic_store_explicit(&next_task, 0, memory_order_relaxed);
    atomic_store_explicit(&dispatch_active, 0, memory_order_relaxed);
    pthread_mutex_unlock(&pm);
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 512 * 1024);
    int created = 0;
    for (; created < nw; created++) {
        if (pthread_create(&workers[created], &attr, worker_main, NULL) != 0) break;
    }
    pthread_attr_destroy(&attr);
    nworkers = created;
    pool_started = 1;
}

void pool_shutdown(void) {
    if (!pool_started) return;
    pthread_mutex_lock(&pm);
    shutting_down = 1;
    generation++;
    pthread_cond_broadcast(&cv_start);
    pthread_mutex_unlock(&pm);
    for (int i = 0; i < nworkers; i++) pthread_join(workers[i], NULL);
    nworkers = 0;
    pool_started = 0;
    shutting_down = 0;
    active_workers = 0;
}

void pool_parallel(PoolFn fn, void *arg, size_t n) {
    if (n == 0) return;
    int expected = 0;
    int acquired = atomic_compare_exchange_strong_explicit(
        &dispatch_active, &expected, 1, memory_order_acq_rel, memory_order_acquire);
    if (!acquired || !pool_started || nworkers == 0 || n == 1) {
        for (size_t i = 0; i < n; i++) fn(arg, i);
        if (acquired) atomic_store_explicit(&dispatch_active, 0, memory_order_release);
        return;
    }
    pthread_mutex_lock(&pm);
    cur_fn = fn;
    cur_arg = arg;
    task_count = n;
    atomic_store_explicit(&next_task, 0, memory_order_relaxed);
    active_workers = nworkers;
    generation++;
    pthread_cond_broadcast(&cv_start);
    pthread_mutex_unlock(&pm);
    run_tasks(fn, arg, n, nworkers + 1);
    pthread_mutex_lock(&pm);
    while (active_workers > 0) pthread_cond_wait(&cv_done, &pm);
    pthread_mutex_unlock(&pm);
    atomic_store_explicit(&dispatch_active, 0, memory_order_release);
}

/* Deterministic ordered loop: fn(arg, idx) runs for every idx in [0, n) and
   finishes before any commit (on the pool when workers exist, inline
   otherwise), then commit(arg, idx) runs for idx = 0..n-1 in ascending order
   on the calling thread.  fn must not depend on commit's mutations, since
   commit always runs after every fn; any state whose order must not depend on
   scheduling belongs in commit. */
void pool_parallel_ordered(PoolFn fn, PoolFn commit, void *arg, size_t n) {
    if (n == 0) return;
    if (!pool_started || nworkers == 0) {
        for (size_t i = 0; i < n; i++) fn(arg, i);
        if (commit)
            for (size_t i = 0; i < n; i++) commit(arg, i);
        return;
    }
    pool_parallel(fn, arg, n);
    if (commit)
        for (size_t i = 0; i < n; i++) commit(arg, i);
}

int pool_workers(void) { return nworkers + 1; }
